//! `db role postgres` on a real server: the role its statement creates, which holds only a
//! SCRAM-SHA-256 verifier, signs in with the password printed on stderr, and the server never
//! saw that password.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_exec::message::Dialect;
use db_support::sql::{self, admin};
use sqlx::ConnectOptions;
use sqlx::postgres::PgConnectOptions;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_printed_verifier_signs_in_with_the_printed_password() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let roles = bma_dbbridge::roles::roles(Dialect::Postgres).unwrap();
    let lines: Vec<&str> = roles.statements.lines().collect();
    let create = lines
        .iter()
        .find(|line| line.starts_with("CREATE ROLE agent_read LOGIN PASSWORD 'SCRAM-SHA-256$"))
        .unwrap();
    let password = roles
        .passwords
        .lines()
        .find_map(|line| line.strip_prefix("agent_read: "))
        .unwrap();
    assert!(!create.contains(password));
    let role = sql::unique("bma_scram");
    pg.exec(&create.replace("agent_read", &role)).await;
    let stored = format!(
        "SELECT count(*) FROM pg_authid WHERE rolname = '{role}' AND rolpassword LIKE 'SCRAM-SHA-256$4096:%'"
    );
    assert_eq!(pg.count(&stored).await, 1);
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(pg.port)
        .username(&role)
        .database(&pg.database);
    let signed_in = options.clone().password(password).connect().await;
    assert!(signed_in.is_ok(), "{:?}", signed_in.err());
    drop(signed_in);
    assert!(
        options
            .password("not-the-password")
            .connect()
            .await
            .is_err()
    );
    pg.exec(&format!("DROP ROLE {role}")).await;
}
