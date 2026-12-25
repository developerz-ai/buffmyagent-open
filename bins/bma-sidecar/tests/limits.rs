//! Serving limits, over real connections: a body that does not arrive in time is 408; past the
//! in-flight limit, or past the byte budget of bodies in flight, a `/v1` call is 503
//! `X_HELPER_BUSY` while `/healthz` still answers.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_exec::{Executor, MemoryApprovals};
use bma_sidecar::serve::serve;
use bma_sidecar::{AppState, AppTokens, Limits};
use common::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A sidecar with `limits`, serving on loopback until the test ends.
async fn start(limits: Limits) -> (SocketAddr, Arc<AppState>) {
    let parts = parts(
        &Arc::new(Net::default()),
        &Pki::new(),
        Arc::new(CountingKeys::default()),
        Arc::new(MemoryApprovals::default()),
        "replica-a",
    );
    let state = AppState::with_limits(
        Executor::new(parts),
        AppTokens::new(TOKEN.as_bytes(), None),
        limits,
    );
    let main = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = main.local_addr().unwrap();
    tokio::spawn(serve(
        state.clone(),
        main,
        None,
        metrics,
        std::future::pending(),
        Duration::from_secs(1),
    ));
    (addr, state)
}

/// Waits, bounded, until the calls and body bytes still free are `free`: what a held request
/// reserved, or what its end gave back, is seen by the sidecar, not assumed after a pause.
async fn free(state: &AppState, free: (usize, usize)) {
    let seen = async {
        while state.admission().free() != free {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), seen)
        .await
        .unwrap_or_else(|_| panic!("free {:?}, wanted {free:?}", state.admission().free()));
}

/// Sends a request head that promises `length` body bytes and sends `body` of them.
async fn send(addr: SocketAddr, method: &str, path: &str, length: usize, body: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: sidecar\r\nauthorization: Bearer {TOKEN}\r\n\
         content-type: application/json\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream
}

/// The status and JSON body of the answer, read to the end of the connection.
async fn answer(mut stream: TcpStream) -> (u16, Value) {
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    let status = text.split(' ').nth(1).unwrap().parse().unwrap();
    let body = text.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_does_not_arrive_in_time_is_408() {
    let (addr, _) = start(Limits {
        max_in_flight: 4,
        body_timeout: Duration::from_millis(200),
        ..Limits::default()
    })
    .await;
    let started = Instant::now();
    let stream = send(addr, "POST", "/v1/classify/sql", 100, b"{").await;
    let (status, body) = answer(stream).await;
    assert_eq!(status, 408);
    assert_eq!(
        body,
        serde_json::json!({ "code": "X_BROKER_REQUEST_INVALID", "cause": "timeout" })
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn past_the_in_flight_limit_a_call_is_busy() {
    let (addr, state) = start(Limits {
        max_in_flight: 1,
        body_timeout: Duration::from_secs(30),
        ..Limits::default()
    })
    .await;
    let bytes = Limits::default().max_body_bytes_in_flight;
    // Holds the one permit: its body never arrives.
    let held = send(addr, "POST", "/v1/classify/sql", 100, b"{").await;
    free(&state, (0, bytes - 100)).await;
    let sql = br#"{"dialect":"postgres","sql":"SELECT 1"}"#;
    let (status, body) = answer(send(addr, "POST", "/v1/classify/sql", sql.len(), sql).await).await;
    assert_eq!(status, 503);
    assert_eq!(
        body,
        serde_json::json!({ "code": "X_HELPER_BUSY", "cause": "in flight" })
    );
    let (status, _) = answer(send(addr, "GET", "/healthz", 0, b"").await).await;
    assert_eq!(status, 200, "/healthz is outside the limit");
    drop(held);
    free(&state, (1, bytes)).await;
    let (status, _) = answer(send(addr, "POST", "/v1/classify/sql", sql.len(), sql).await).await;
    assert_eq!(status, 200, "the permit comes back when the call ends");
}

#[tokio::test(flavor = "multi_thread")]
async fn past_the_body_byte_budget_a_call_is_busy() {
    let (addr, state) = start(Limits {
        max_in_flight: 16,
        body_timeout: Duration::from_secs(30),
        max_body_bytes_in_flight: 1000,
    })
    .await;
    // Reserves 800 of the 1000 bytes: its body never arrives.
    let held = send(addr, "POST", "/v1/classify/sql", 800, b"{").await;
    free(&state, (15, 200)).await;
    let sql = br#"{"dialect":"postgres","sql":"SELECT 1"}"#;
    let (status, _) = answer(send(addr, "POST", "/v1/classify/sql", sql.len(), sql).await).await;
    assert_eq!(status, 200, "a small body fits beside it");
    let mut padded = sql.to_vec();
    padded.resize(300, b' ');
    let (status, body) =
        answer(send(addr, "POST", "/v1/classify/sql", padded.len(), &padded).await).await;
    assert_eq!(status, 503);
    assert_eq!(
        body,
        serde_json::json!({ "code": "X_HELPER_BUSY", "cause": "body bytes" })
    );
    // A body of unknown length reserves the 40 MiB a body may reach: over this budget.
    let mut chunked = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/classify/sql HTTP/1.1\r\nhost: sidecar\r\nauthorization: Bearer {TOKEN}\r\n\
         transfer-encoding: chunked\r\nconnection: close\r\n\r\n0\r\n\r\n"
    );
    chunked.write_all(head.as_bytes()).await.unwrap();
    let (status, _) = answer(chunked).await;
    assert_eq!(status, 503, "an unknown length reserves the whole limit");
    drop(held);
    free(&state, (16, 1000)).await;
    let (status, _) =
        answer(send(addr, "POST", "/v1/classify/sql", padded.len(), &padded).await).await;
    assert_eq!(status, 200, "the bytes come back when the call ends");
}

/// A refusal sent before the request body was read still reaches the client whole: the sidecar
/// closes lingering, so the unread body does not reset the connection under the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_before_the_body_was_read_arrives_whole() {
    let (addr, state) = start(Limits {
        max_in_flight: 1,
        body_timeout: Duration::from_secs(30),
        ..Limits::default()
    })
    .await;
    let bytes = Limits::default().max_body_bytes_in_flight;
    // Holds the one permit: its body never arrives.
    let held = send(addr, "POST", "/v1/classify/sql", 100, b"{").await;
    free(&state, (0, bytes - 100)).await;
    // 32 KiB the sidecar refuses without reading; every round must get the whole answer.
    let big = vec![b' '; 32 * 1024];
    for _ in 0..50 {
        let stream = send(addr, "POST", "/v1/classify/sql", big.len(), &big).await;
        let (status, body) = answer(stream).await;
        assert_eq!(status, 503);
        assert_eq!(
            body,
            serde_json::json!({ "code": "X_HELPER_BUSY", "cause": "in flight" })
        );
    }
    drop(held);
}
