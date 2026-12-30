//! What a refused `sql` call says of its sending (`meta.sent`): a connection that was never made
//! carried no statement, and one that ends while the server commits may have written. The second
//! needs `BMA_TEST_PG_ADMIN_URL` (see `sql_support`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bma_exec::ExecResult;
use serde_json::{Value, json};
use sql_support::{Login, PASSWORD, admin, assert_no_password, code, helper, request, run, unique};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn sent(result: &ExecResult) -> Value {
    serde_json::to_value(result).unwrap()["meta"]["sent"].clone()
}

/// A write of one row as `user`.
async fn insert(port: u16, database: &str, user: &str, table: &str, limits: Value) -> ExecResult {
    let login = Login {
        host: "127.0.0.1",
        port,
        database,
        user,
    };
    let sql = format!("INSERT INTO {table} VALUES (1)");
    let call = request("postgres", "write", &login, &sql, json!([]), limits);
    let result = run(&helper(), &call).await;
    assert_no_password(&result);
    result
}

#[tokio::test]
async fn a_connection_that_was_never_made_sent_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The server takes the connection and says nothing: the call's time runs out on the login.
    let limits = json!({ "deadline_ms": 300 });
    let result = insert(port, "app", "app", "t", limits).await;
    assert_eq!(code(&result), Some("X_SQL_TIMEOUT"), "{result:?}");
    assert!(result.request_hash.is_some(), "{result:?}");
    assert_eq!(sent(&result), false, "{result:?}");
    // Nobody listens there any more.
    drop(listener);
    let result = insert(port, "app", "app", "t", json!({})).await;
    assert_eq!(code(&result), Some("X_SQL_CONNECT"), "{result:?}");
    assert_eq!(sent(&result), false, "{result:?}");
}

/// Forwards one connection after the other to `port`, and closes it once the server answered a
/// `COMMIT`, without the answer.
async fn cut_at_commit(port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tokio::spawn(forward(client, server));
        }
    });
    at
}

async fn forward(client: TcpStream, server: TcpStream) {
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    let committing = Arc::new(AtomicBool::new(false));
    let seen = committing.clone();
    let asking = async move {
        const COMMIT: &[u8] = b"COMMIT\0";
        let mut buffer = vec![0u8; 16 * 1024];
        // The end of what came before: the command may arrive in two reads.
        let mut read = Vec::new();
        while let Ok(n @ 1..) = from_client.read(&mut buffer).await {
            read.extend_from_slice(&buffer[..n]);
            let commit = read.windows(COMMIT.len()).any(|at| at == COMMIT);
            seen.fetch_or(commit, Ordering::SeqCst);
            read.drain(..read.len().saturating_sub(COMMIT.len() - 1));
            if to_server.write_all(&buffer[..n]).await.is_err() {
                return;
            }
        }
    };
    let answering = async move {
        let mut buffer = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = from_server.read(&mut buffer).await {
            if committing.load(Ordering::SeqCst) || to_client.write_all(&buffer[..n]).await.is_err()
            {
                return;
            }
        }
    };
    tokio::select! {
        () = asking => {}
        () = answering => {}
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_ends_during_the_commit_may_have_written() {
    let Some(mut db) = admin::pg().await else {
        return;
    };
    let (role, table) = (unique("bma_writer"), unique("bma_kept"));
    for sql in [
        format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"),
        format!("CREATE TABLE {table} (n int PRIMARY KEY)"),
        format!("GRANT SELECT, INSERT ON {table} TO {role}"),
    ] {
        db.exec(&sql).await;
    }
    let port = cut_at_commit(db.port).await;
    let result = insert(port, &db.database, &role, &table, json!({})).await;
    assert_eq!(code(&result), Some("X_SQL_CONNECT"), "{result:?}");
    assert_eq!(sent(&result), true, "{result:?}");
    let rows = format!("SELECT count(*) FROM {table}");
    assert_eq!(db.count(&rows).await, 1, "the server had committed it");
    // A statement the server refused was sent to it too.
    let result = insert(db.port, &db.database, &role, &table, json!({})).await;
    assert_eq!(code(&result), Some("X_SQL_DIALECT"), "{result:?}");
    assert_eq!(sent(&result), true, "{result:?}");
    // A login the server turned away carried no statement.
    let nobody = unique("bma_nobody");
    let result = insert(db.port, &db.database, &nobody, &table, json!({})).await;
    assert_eq!(code(&result), Some("X_SQL_LOGIN_REFUSED"), "{result:?}");
    assert_eq!(sent(&result), false, "{result:?}");
}
