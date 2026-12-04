//! `105/07` on MySQL: as `local_pg.rs`, a loopback server works only with the sealed
//! `allow_private` and the local mark, and is refused with `X_HOST_PRIVATE_ADDRESS` without
//! either. Unix sockets are dialect-free and covered in `local_pg.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_capability::Cancel;
use db_support::sql::{self, Login, admin};
use db_support::{as_probe, db_probe, host, mark, scope, sealed_flag};
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_needs_the_sealed_flag_and_the_local_mark() {
    let Some(mut my) = admin::mysql().await else {
        return;
    };
    let user = sql::unique("bma_local");
    let database = sql::unique("bma_db");
    my.exec(&format!("CREATE DATABASE {database}")).await;
    my.exec(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{}'",
        sql::PASSWORD
    ))
    .await;
    my.exec(&format!("GRANT SELECT ON {database}.* TO '{user}'@'%'"))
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
        "SELECT 1 AS one",
        json!([]),
        json!({}),
    );
    for (marked, sealed) in [(false, true), (true, false), (false, false), (true, true)] {
        let host = host();
        if marked {
            mark(&host);
        }
        let call = sealed_flag(call.clone(), &login, sealed);
        let id: bma_types::ConnectionId = sql::CONNECTION.parse().unwrap();
        let executor = bma_capability::Host::executor(&*host, id);
        let mut fresh = call.clone();
        fresh["id"] = json!(sql::ulid());
        let result = sql::run(&executor, &fresh).await;
        let probe = db_probe(&scope(&host), &as_probe(call, "mysql"), Cancel::never()).await;
        if marked && sealed {
            assert_eq!(sql::code(&result), None, "{result:?}");
            let probe = probe.unwrap();
            assert_eq!(probe["tls"], "optional");
            assert_eq!(probe["can_write_any"], false, "{probe:?}");
        } else {
            assert_eq!(
                sql::code(&result),
                Some("X_HOST_PRIVATE_ADDRESS"),
                "{marked} {sealed}"
            );
            let refused = probe.unwrap_err();
            assert_eq!(
                refused.code.as_str(),
                "X_HOST_PRIVATE_ADDRESS",
                "{marked} {sealed}"
            );
        }
    }
    my.exec(&format!("DROP USER '{user}'@'%'; DROP DATABASE {database}"))
        .await;
}
