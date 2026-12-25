//! Shutdown: on the stop signal the sidecar answers 503 and stops; an idle one drains at once,
//! and a call still running at the drain deadline is cut.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_exec::MemoryApprovals;
use bma_sidecar::serve::{Stopped, serve};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn listeners() -> (TcpListener, TcpListener) {
    (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_sidecar_drains_at_once() {
    let (state, _, _) = lone();
    let (main, metrics) = listeners().await;
    let (stop, stopped) = oneshot::channel::<()>();
    let started = Instant::now();
    let task = tokio::spawn(serve(
        state.clone(),
        main,
        None,
        metrics,
        async move {
            let _ = stopped.await;
        },
        Duration::from_secs(25),
    ));
    stop.send(()).unwrap();
    assert_eq!(task.await.unwrap(), Stopped::Drained);
    assert!(state.is_draining());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_past_the_drain_deadline_is_cut() {
    let pki = Pki::new();
    // An upstream that holds the connection open without a byte (an empty chunk is a pause).
    let upstream = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_: &support::Recorded| vec![Vec::new(), Vec::new(), Vec::new()]),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, upstream.addr);
    let keys = Arc::new(CountingKeys::default());
    let (state, _) = app(parts(
        &net,
        &pki,
        keys,
        Arc::new(MemoryApprovals::default()),
        "a",
    ));
    let (main, metrics) = listeners().await;
    let addr = main.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(serve(
        state,
        main,
        None,
        metrics,
        async move {
            let _ = stopped.await;
        },
        Duration::from_millis(300),
    ));
    let body = exec_request(1, "https://api.example.com/slow").to_string();
    let mut client = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/exec HTTP/1.1\r\nhost: s\r\nauthorization: Bearer {TOKEN}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(body.as_bytes()).await.unwrap();
    while upstream.requests().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(()).unwrap();
    let started = Instant::now();
    assert_eq!(task.await.unwrap(), Stopped::Cut);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest).await;
    assert!(
        rest.is_empty(),
        "the cut call was answered: {}",
        String::from_utf8_lossy(&rest)
    );
}
