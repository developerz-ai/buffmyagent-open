//! An 8 MiB body over `chunk` frames, as an `http` call and as an `mcp_http` `tools/call`: it
//! reaches the upstream intact, and the daemon's peak memory grows by less than 3 times the body.
//!
//! The bar is under 3 times the body. The request (base64 inside JSON, about 1.33 times the
//! body) is reassembled into a buffer of exactly its size, parsed, and dropped before the call
//! runs; the executor moves the base64 text out of the parsed request and drops it once decoded.
//! An `mcp_http` body is decoded once too, and the gate reads that same buffer, borrowing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Peak memory is read from /proc (VmHWM); the daemon socket is Unix only.
#![cfg(target_os = "linux")]

mod support;

use std::sync::{Arc, Mutex};

use serde_json::json;
use sha2::{Digest, Sha256};
use support::exec::{CONNECTION, http_exec};
use support::node::envelope;
use support::pki::{Handler, serve};
use support::seed::{enrol, mark_local};
use support::{ORG_A, World};

const BODY: usize = 8 * 1024 * 1024;

/// The peak resident set of `pid`, in bytes (`VmHWM`).
fn peak(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap();
    let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib * 1024
}

/// Sends `body` through the transfer as a call of `kind` and answers the daemon's peak growth in
/// bytes.
async fn send_eight_mib(kind: &str, body: Vec<u8>) -> u64 {
    let world = World::new().await;
    let seeded = enrol(&world, "acme", ORG_A, Vec::new());
    mark_local(&world, &seeded, CONNECTION);
    let received: Arc<Mutex<Option<[u8; 32]>>> = Arc::default();
    let record = Arc::clone(&received);
    let handler: Handler = Arc::new(move |request| {
        *record.lock().unwrap() = Some(Sha256::digest(&request.body).into());
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            b"{}".to_vec(),
        )
    });
    let api = serve(world.pki.server("127.0.0.1"), handler).await;
    let helper = world.start();
    let mut device = world.node.accept().await;
    device.frame("hello").await;

    let url = format!("https://127.0.0.1:{}/v1/upload", api.port());
    let secret = b"not-a-real-upload-key-0001";
    let mut call = http_exec(
        ORG_A,
        &seeded.vault,
        api.port(),
        secret,
        "POST",
        &url,
        Some(&body),
    );
    call["connection"]["kind"] = kind.into();
    call["limits"] = json!({ "request_body_bytes": 16 * 1024 * 1024, "deadline_ms": 120_000 });
    let bytes = serde_json::to_vec(&call).unwrap();
    drop(call);
    let before = peak(helper.pid());
    let pieces = bma_proto::chunk::split("upload-1", &bytes).unwrap();
    for piece in pieces {
        let reply = device
            .request(envelope("chunk", serde_json::to_value(piece).unwrap()))
            .await;
        assert_eq!(reply["ok"], true, "{reply}");
    }
    let reply = device
        .request(envelope("exec", json!({ "xfer": "upload-1" })))
        .await;
    assert_eq!(reply["body"]["status"], "ok", "{reply}");
    assert_eq!(reply["body"]["http"]["status"], 200);
    let want: [u8; 32] = Sha256::digest(&body).into();
    assert_eq!(
        *received.lock().unwrap(),
        Some(want),
        "the body arrived changed"
    );

    let grown = peak(helper.pid()).saturating_sub(before);
    eprintln!(
        "{kind}: request {} bytes, body {} bytes, peak grew by {grown} bytes",
        bytes.len(),
        body.len()
    );
    assert!(helper.stop().await.success());
    grown
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_eight_mib_body_arrives_intact_under_three_times_its_size() {
    let body: Vec<u8> = (0..BODY).map(|at| (at * 31 % 251) as u8).collect();
    let grown = send_eight_mib("http", body).await;
    assert!(grown < 3 * BODY as u64, "peak grew by {grown} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_eight_mib_mcp_tool_call_arrives_intact_under_three_times_its_size() {
    let pad = "x".repeat(BODY - 100);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": { "name": "upload", "arguments": { "pad": pad } } })
    .to_string()
    .into_bytes();
    drop(pad);
    let size = body.len() as u64;
    let grown = send_eight_mib("mcp_http", body).await;
    assert!(grown < 3 * size, "peak grew by {grown} bytes");
}
