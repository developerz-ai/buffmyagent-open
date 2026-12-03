//! `105/07` step 6: a request that goes away cancels the running query on the server. The call
//! is dropped mid-statement, as the daemon drops a call whose tunnel request was cancelled. The
//! executor handed exactly one cancel to the runtime and it confirmed the statement gone (a
//! settle counts no survivor), and the server runs no query of it (`pg_stat_activity`, MySQL's
//! processlist). Postgres would also end `pg_sleep` on its own once it sees the client gone
//! (`client_connection_check_interval`): the count of cancels is what proves the guard ran.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use std::time::Duration;

use db_support::sql::{self, Login, admin};
use db_support::{host, mark};
use serde_json::json;

async fn dropped_after_a_second(host: &db_support::TestHost, call: serde_json::Value) {
    let id: bma_types::ConnectionId = sql::CONNECTION.parse().unwrap();
    let executor = bma_capability::Host::executor(host, id);
    assert_eq!(executor.cancels_handed(), 0);
    let running = {
        let executor = std::sync::Arc::clone(&executor);
        tokio::spawn(async move { sql::run(&executor, &call).await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert_eq!(executor.cancels_handed(), 1, "no cancel was handed over");
    assert_eq!(
        executor.settle_cancels(Duration::from_secs(5)).await,
        0,
        "the cancel did not confirm the statement gone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_postgres_call_leaves_no_running_query() {
    let Some(mut pg) = admin::pg().await else {
        return;
    };
    let role = sql::unique("bma_cancel");
    pg.exec(&format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{}'",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: pg.port,
        database: &pg.database,
        user: &role,
    };
    let call = sql::request(
        "postgres",
        "read",
        &login,
        "SELECT pg_sleep(30)",
        json!([]),
        json!({}),
    );
    let host = host();
    mark(&host);
    let running = format!(
        "SELECT count(*) FROM pg_stat_activity WHERE usename = '{role}' AND state = 'active'"
    );
    dropped_after_a_second(&host, call).await;
    assert_eq!(pg.count(&running).await, 0, "the query still runs");
    pg.exec(&format!("DROP ROLE {role}")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_mysql_call_leaves_no_running_query() {
    let Some(mut my) = admin::mysql().await else {
        return;
    };
    let user = sql::unique("bma_cancel");
    let database = sql::unique("bma_cdb");
    my.exec(&format!("CREATE DATABASE {database}")).await;
    my.exec(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{}'; GRANT SELECT ON {database}.* TO '{user}'@'%'",
        sql::PASSWORD
    ))
    .await;
    let login = Login {
        host: "127.0.0.1",
        port: my.port,
        database: &database,
        user: &user,
    };
    let call = sql::request(
        "mysql",
        "read",
        &login,
        "SELECT SLEEP(30)",
        json!([]),
        json!({}),
    );
    let host = host();
    mark(&host);
    let running = format!(
        "SELECT count(*) FROM information_schema.PROCESSLIST WHERE USER = '{user}' AND COMMAND = 'Query'"
    );
    dropped_after_a_second(&host, call).await;
    assert_eq!(my.count(&running).await, 0, "the query still runs");
    my.exec(&format!("DROP USER '{user}'@'%'; DROP DATABASE {database}"))
        .await;
}
