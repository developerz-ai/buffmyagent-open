//! Two replicas behind a round-robin balancer: any replica serves any call.
//!
//! - 100 calls on one client connection all succeed, half on each replica.
//! - A 40 KiB result made on replica A is read through the app's routing (the read goes to the
//!   replica the result names, as the app does through the headless Service) while the
//!   balancer points at B; sent to B it is not found.
//! - An approval proof spent on A is refused as replayed on B, given a store both replicas share.
//!   That store does not exist in production yet: the one `MemoryApprovals` here models slice
//!   25's shared bucket, and this test is the model that slice wires in. Until then production
//!   (`wiring::parts`) refuses every approval with nothing dialed (`tests/refusals.rs`).

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::{Request, State};
use axum::response::Response;
use base64::Engine;
use bma_exec::{ApprovalStore, MemoryApprovals};
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

/// The header the app's routing sets to address one replica.
const REPLICA: &str = "x-bma-replica";
const BIG: usize = 40 * 1024;

struct Balancer {
    replicas: Vec<(String, Router)>,
    next: AtomicUsize,
}

async fn balance(State(balancer): State<Arc<Balancer>>, request: Request) -> Response {
    let named = request
        .headers()
        .get(REPLICA)
        .and_then(|v| v.to_str().ok())
        .and_then(|name| balancer.replicas.iter().find(|(n, _)| n == name));
    let (_, router) = match named {
        Some(replica) => replica,
        None => {
            let at = balancer.next.fetch_add(1, Ordering::SeqCst);
            &balancer.replicas[at % balancer.replicas.len()]
        }
    };
    router.clone().oneshot(request).await.unwrap()
}

fn big_body() -> Vec<u8> {
    (0..BIG).map(|i| b'a' + (i % 26) as u8).collect()
}

/// Two replicas sharing one approval store (slice 25's model, not production's), behind a balancer on loopback, and the upstream.
async fn cluster() -> (std::net::SocketAddr, Server) {
    let pki = Pki::new();
    let upstream = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|request: &support::Recorded| {
            let body = if request.target == "/big" {
                big_body()
            } else {
                b"hi".to_vec()
            };
            reply(200, &[("content-type", "application/octet-stream")], &body)
        }),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, upstream.addr);
    let approvals: Arc<dyn ApprovalStore> = Arc::new(MemoryApprovals::default());
    let replicas = ["replica-a", "replica-b"]
        .iter()
        .map(|name| {
            let keys = Arc::new(CountingKeys::default());
            let (_, router) = app(parts(&net, &pki, keys, approvals.clone(), name));
            ((*name).to_owned(), router)
        })
        .collect();
    let balancer = Arc::new(Balancer {
        replicas,
        next: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(balance).with_state(balancer);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, upstream)
}

/// One keep-alive HTTP/1.1 connection, written by hand: no HTTP client outside the broker.
struct Conn {
    stream: BufReader<TcpStream>,
}

impl Conn {
    async fn open(addr: std::net::SocketAddr) -> Self {
        Self {
            stream: BufReader::new(TcpStream::connect(addr).await.unwrap()),
        }
    }

    async fn post(&mut self, path: &str, replica: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nhost: sidecar\r\nauthorization: Bearer {TOKEN}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n",
            body.len()
        );
        if let Some(name) = replica {
            head.push_str(&format!("{REPLICA}: {name}\r\n"));
        }
        head.push_str("\r\n");
        let writer = self.stream.get_mut();
        writer.write_all(head.as_bytes()).await.unwrap();
        writer.write_all(body).await.unwrap();
        let mut line = String::new();
        self.stream.read_line(&mut line).await.unwrap();
        let status: u16 = line.split(' ').nth(1).unwrap().parse().unwrap();
        let mut length = 0;
        loop {
            line.clear();
            self.stream.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
            assert!(
                !name.eq_ignore_ascii_case("transfer-encoding"),
                "chunked answer"
            );
        }
        let mut body = vec![0u8; length];
        self.stream.read_exact(&mut body).await.unwrap();
        (status, body)
    }

    async fn exec(&mut self, request: &Value) -> Value {
        let (status, body) = self
            .post("/v1/exec", None, request.to_string().as_bytes())
            .await;
        assert_eq!(status, 200);
        serde_json::from_slice(&body).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_calls_on_one_connection_all_succeed() {
    let (addr, upstream) = cluster().await;
    let mut conn = Conn::open(addr).await;
    for n in 0..100 {
        let result = conn
            .exec(&exec_request(1000 + n, "https://api.example.com/x"))
            .await;
        assert_eq!(result["status"], "ok", "call {n}: {result}");
        assert_eq!(result["http"]["status"], 200);
    }
    assert_eq!(upstream.requests().len(), 100);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_result_is_read_from_the_replica_that_made_it() {
    let (addr, _upstream) = cluster().await;
    let mut conn = Conn::open(addr).await;
    let mut request = exec_request(2000, "https://api.example.com/big");
    request["limits"] = json!({ "inline_bytes": 1024 });
    // Round robin from the start: this call lands on A, and the balancer then points at B.
    let result = conn.exec(&request).await;
    assert_eq!(result["status"], "ok", "{result}");
    let body = &result["body"];
    assert_eq!(body["replica"], "replica-a");
    assert_eq!(body["bytes"], BIG);
    let preview = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body["preview_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(preview, big_body()[..2048]);
    let read = json!({
        "handle": body["handle"], "org": ORG, "project": PROJECT, "offset": 0, "len": BIG
    })
    .to_string();
    let (status, answer) = conn.post("/v1/handles/read", None, read.as_bytes()).await;
    assert_eq!(status, 404, "the balancer's pick, B, does not hold it");
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["code"], "X_BROKER_HANDLE_NOT_FOUND");
    let named = body["replica"].as_str().unwrap();
    let (status, bytes) = conn
        .post("/v1/handles/read", Some(named), read.as_bytes())
        .await;
    assert_eq!(status, 200);
    assert_eq!(bytes, big_body());
    let other = json!({
        "handle": body["handle"], "org": ORG, "project": ITEM, "offset": 0, "len": BIG
    })
    .to_string();
    let (status, _) = conn
        .post("/v1/handles/read", Some(named), other.as_bytes())
        .await;
    assert_eq!(status, 404, "another project reads it as unknown");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_shared_store_a_proof_spent_on_one_replica_is_replayed_on_the_other() {
    let (addr, upstream) = cluster().await;
    let mut conn = Conn::open(addr).await;
    let mut first = exec_request(3000, "https://api.example.com/x");
    first["approval"] = json!({ "proof": "opaque" });
    let mut second = exec_request(3001, "https://api.example.com/x");
    second["approval"] = first["approval"].clone();
    second["nonce"] = first["nonce"].clone();
    let accepted = conn.exec(&first).await;
    assert_eq!(accepted["status"], "ok", "{accepted}");
    let replayed = conn.exec(&second).await;
    assert_eq!(replayed["code"], "X_HELPER_APPROVAL_REFUSED", "{replayed}");
    assert_eq!(upstream.requests().len(), 1, "the replay was not sent");
}
