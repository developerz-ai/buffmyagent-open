//! What the executor says when a database turns the login itself away, on both servers (see
//! `sql_support`): a code of its own, so the app can ask for another login. A database that is
//! not there or not open to a user whose login was taken stays `X_SQL_CONNECT`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use bma_exec::{ExecResult, Executor};
use serde_json::json;
use sql_support::{Login, PASSWORD, admin, assert_no_password, code, helper, request, run, unique};

const LOGIN: (&str, &str) = ("X_SQL_LOGIN_REFUSED", "authentication failed");
const GONE: (&str, &str) = ("X_SQL_CONNECT", "database not found");
const CLOSED: (&str, &str) = ("X_SQL_CONNECT", "no access to the database");

/// `SELECT 1` as `user` on `database`, with the password every request here is sealed with.
async fn ask(on: &Executor, dialect: &str, port: u16, database: &str, user: &str) -> ExecResult {
    let login = Login {
        host: "127.0.0.1",
        port,
        database,
        user,
    };
    let call = request(dialect, "read", &login, "SELECT 1", json!([]), json!({}));
    run(on, &call).await
}

/// Each `(user, database)` answers its code and fixed cause, and never the password.
async fn assert_answers(dialect: &str, port: u16, cases: &[(&str, &str, (&str, &str))]) {
    for (user, database, wanted) in cases {
        let result = ask(&helper(), dialect, port, database, user).await;
        let said = (code(&result).unwrap(), result.cause.as_deref().unwrap());
        assert_eq!(said, *wanted, "{user} on {database}: {result:?}");
        assert_no_password(&result);
    }
}

#[tokio::test]
async fn postgres_a_refused_login_is_told_from_a_database_that_is_not_there() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let [right, wrong, barred, nobody] =
        ["bma_right", "bma_wrong", "bma_barred", "bma_nobody"].map(unique);
    for (role, may, password) in [
        (&right, "LOGIN", PASSWORD),
        (&wrong, "LOGIN", "another-made-up-pw"),
        (&barred, "NOLOGIN", PASSWORD),
    ] {
        db.exec(&format!("CREATE ROLE {role} {may} PASSWORD '{password}'"))
            .await;
    }
    let closed = format!("{right}_closed");
    db.exec(&format!("CREATE DATABASE {closed}")).await;
    db.exec(&format!("REVOKE CONNECT ON DATABASE {closed} FROM PUBLIC"))
        .await;
    let gone = format!("{right}_gone");
    let cases = [
        (&*wrong, &*db.database, LOGIN),
        (&barred, &db.database, LOGIN),
        (&nobody, &db.database, LOGIN),
        (&right, &gone, GONE),
        (&right, &closed, CLOSED),
    ];
    assert_answers("postgres", db.port, &cases).await;
}

#[tokio::test]
async fn mysql_a_refused_login_is_told_from_a_database_that_is_not_there() {
    let Some(mut db) = admin::mysql().await else {
        return;
    };
    let [right, wrong, locked, expired, nobody] = [
        "bma_right",
        "bma_wrong",
        "bma_locked",
        "bma_expired",
        "bma_nobody",
    ]
    .map(unique);
    let (open, gone) = (format!("{right}_db"), format!("{right}_gone"));
    let closed = format!("{right}_closed");
    for database in [&open, &closed] {
        db.exec(&format!("CREATE DATABASE {database}")).await;
    }
    for (user, password, state) in [
        (&right, PASSWORD, ""),
        (&wrong, "another-one", ""),
        (&locked, PASSWORD, "ACCOUNT LOCK"),
        (&expired, PASSWORD, "PASSWORD EXPIRE"),
    ] {
        db.exec(&format!(
            "CREATE USER '{user}'@'%' IDENTIFIED BY '{password}' {state}"
        ))
        .await;
        for database in [&open, &gone] {
            db.exec(&format!("GRANT ALL ON {database}.* TO '{user}'@'%'"))
                .await;
        }
    }
    let cases = [
        (&*wrong, &*open, LOGIN),
        (&nobody, &open, LOGIN),
        (&locked, &open, LOGIN),
        (&expired, &open, LOGIN),
        (&right, &gone, GONE),
        (&right, &closed, CLOSED),
    ];
    assert_answers("mysql", db.port, &cases).await;
}

#[tokio::test]
async fn a_refused_login_is_not_tried_without_end() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let role = unique("bma_wrong");
    db.exec(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'another-made-up-pw'"
    ))
    .await;
    let exec = helper();
    for _ in 0..5 {
        let result = ask(&exec, "postgres", db.port, &db.database, &role).await;
        assert_eq!(code(&result), Some(LOGIN.0), "{result:?}");
    }
    let result = ask(&exec, "postgres", db.port, &db.database, &role).await;
    assert_eq!(code(&result), Some("X_SQL_TIMEOUT"), "{result:?}");
    assert!(result.meta.breaker, "no sixth login: {result:?}");
}
