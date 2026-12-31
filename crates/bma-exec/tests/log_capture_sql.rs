//! A database that refuses the login, and one that refuses the statement and quotes it: the
//! password, the statement's own text and its parameters are in neither the result nor any log
//! line at `TRACE`. The drivers can log every statement they run (`sqlx`), so this holds the
//! executor to having turned that off. One test, as the capture is the process's: the databases
//! are set up before it starts. Skipped without them, as the other `sql` tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/log_support/mod.rs"]
mod log_support;
mod sql_support;

use log_support::{held_in, record};
use serde_json::{Value, json};
use sql_support::{Login, PASSWORD, admin, code, helper, request, run, unique};

const IN_SQL: &str = "canary-in-the-statement-0001";
const NAMED: &str = "canary_named_in_the_statement_0002";
const PARAM: &str = "canary-in-a-parameter-0003";

/// What a role with the right password, and one with another, reach.
struct Place {
    dialect: &'static str,
    port: u16,
    database: String,
    right: String,
    wrong: String,
    /// The administrator's connection: both logins are dropped with it.
    _admin: Box<dyn std::any::Any>,
}

async fn postgres() -> Option<Place> {
    let mut db = admin::pg().await?;
    let (right, wrong) = (unique("bma_right"), unique("bma_wrong"));
    db.exec(&format!("CREATE ROLE {right} LOGIN PASSWORD '{PASSWORD}'"))
        .await;
    db.exec(&format!("CREATE ROLE {wrong} LOGIN PASSWORD 'another-one'"))
        .await;
    Some(Place {
        dialect: "postgres",
        port: db.port,
        database: db.database.clone(),
        right,
        wrong,
        _admin: Box::new(db),
    })
}

async fn mysql() -> Option<Place> {
    let mut db = admin::mysql().await?;
    let (right, wrong) = (unique("bma_right"), unique("bma_wrong"));
    let database = format!("{right}_db");
    db.exec(&format!("CREATE DATABASE {database}")).await;
    for (user, password) in [(&right, PASSWORD), (&wrong, "another-one")] {
        db.exec(&format!(
            "CREATE USER '{user}'@'%' IDENTIFIED BY '{password}'"
        ))
        .await;
        db.exec(&format!("GRANT ALL ON {database}.* TO '{user}'@'%'"))
            .await;
    }
    Some(Place {
        dialect: "mysql",
        port: db.port,
        database,
        right,
        wrong,
        _admin: Box::new(db),
    })
}

#[tokio::test]
async fn a_failed_statement_leaves_nothing_in_the_log() {
    let places = [postgres().await, mysql().await];
    let log = record();
    tracing::info!("the databases are set up");
    let hidden = [PASSWORD, IN_SQL, NAMED, PARAM].map(str::as_bytes);
    for place in places.into_iter().flatten() {
        // Fails when it runs, not when it is prepared: only a statement that runs gets to the
        // driver's own log. Each server quotes the value it could not read in its error.
        let unread = match place.dialect {
            "postgres" => format!("SELECT CAST($1 AS int), '{IN_SQL}'"),
            _ => format!("SELECT UUID_TO_BIN(?), '{IN_SQL}'"),
        };
        let quoted = format!("SELECT {NAMED} FROM (SELECT '{IN_SQL}' AS a) AS t");
        let two = format!("SELECT 1; SELECT '{IN_SQL}'");
        let cases: [(&str, &str, &str, Value); 4] = [
            (&place.wrong, "X_SQL_LOGIN_REFUSED", "SELECT 1", json!([])),
            (&place.right, "X_SQL_DIALECT", &quoted, json!([])),
            (
                &place.right,
                "X_SQL_DIALECT",
                &unread,
                json!([{ "t": "text", "v": PARAM }]),
            ),
            (&place.right, "X_SQL_MULTI_STATEMENT", &two, json!([])),
        ];
        for (user, wanted, sql, params) in cases {
            let login = Login {
                host: "127.0.0.1",
                port: place.port,
                database: &place.database,
                user,
            };
            let call = request(place.dialect, "read", &login, sql, params, json!({}));
            let result = run(&helper(), &call).await;
            assert_eq!(code(&result), Some(wanted), "{}: {result:?}", place.dialect);
            let said = serde_json::to_vec(&result).unwrap();
            let held = held_in(&said, &hidden);
            assert!(held.is_empty(), "{}: {result:?}", place.dialect);
        }
    }
    log.assert_free_of(&hidden);
}
