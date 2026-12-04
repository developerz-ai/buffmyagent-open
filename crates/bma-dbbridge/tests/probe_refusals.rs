//! `db.probe` refusals that need no database: they happen before anything is dialed or opened.
//! A `unix:` host is refused with one cause whatever the path and the mark (nothing tells the
//! cloud which paths exist), and a connection marked local for one host cannot be aimed at
//! another private one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod db_support;

use bma_capability::Cancel;
use db_support::sql::{self, Login};
use db_support::{as_probe, db_probe, host, mark, mark_hosts, scope};
use serde_json::json;

fn call(host: &str, port: u16) -> serde_json::Value {
    let login = Login {
        host: "127.0.0.1",
        port,
        database: "app",
        user: "agent_read",
    };
    let mut call = sql::request("postgres", "read", &login, "SELECT 1", json!([]), json!({}));
    call["connection"]["hosts"] = json!([host]);
    as_probe(call, "postgres")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unix_host_is_refused_alike_and_nothing_is_opened() {
    #[cfg(unix)]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let real = dir.path().canonicalize().unwrap().join(".s.PGSQL.5432");
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
    #[cfg(unix)]
    listener.set_nonblocking(true).unwrap();
    // A binding names a Unix path: on Windows the socket file's own path is not one.
    #[cfg(unix)]
    let first = format!("unix:{}", real.display());
    #[cfg(not(unix))]
    let first = "unix:/run/postgresql/.s.PGSQL.5432".to_owned();
    let paths = [
        first,
        "unix:/var/run/docker.sock".to_owned(),
        "unix:/nowhere/at/all".to_owned(),
    ];
    let mut causes = Vec::new();
    for marked in [false, true] {
        let host = host();
        if marked {
            mark(&host);
        }
        for path in &paths {
            let refused = db_probe(&scope(&host), &call(path, 5432), Cancel::never())
                .await
                .unwrap_err();
            assert_eq!(refused.code.as_str(), "X_HELPER_UNSUPPORTED", "{path}");
            causes.push(refused.cause);
        }
    }
    causes.dedup();
    assert_eq!(causes.len(), 1, "{causes:?}");
    // Nobody connected to the socket that exists.
    #[cfg(unix)]
    assert!(listener.accept().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_marked_for_one_host_cannot_be_aimed_at_another() {
    let host = host();
    mark_hosts(&host, &["10.0.0.5"]);
    for target in ["127.0.0.1", "192.168.1.1", "localhost"] {
        let refused = db_probe(&scope(&host), &call(target, 5432), Cancel::never())
            .await
            .unwrap_err();
        assert_eq!(refused.code.as_str(), "X_HOST_PRIVATE_ADDRESS", "{target}");
        assert_eq!(refused.cause.as_deref(), Some("host not marked local"));
    }
}
