//! The fake cloud sends an `exec` for a local test API through the real daemon: the credential
//! is injected, the upstream sees it, and the result comes back with it scrubbed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Drives the daemon over its Unix socket; the Windows named pipe is not built yet.
#![cfg(unix)]

mod support;

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use support::exec::{CONNECTION, http_exec};
use support::node::envelope;
use support::pki::{Handler, Recorded, serve};
use support::seed::{enrol, mark_local};
use support::{ORG_A, World};

/// A secret made at run time.
fn canary() -> Vec<u8> {
    format!("{}-{}-{}", "canary", "api", std::process::id()).into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exec_reaches_a_local_api_with_its_credential_and_comes_back_clean() {
    let world = World::new().await;
    let seeded = enrol(&world, "acme", ORG_A, Vec::new());
    mark_local(&world, &seeded, CONNECTION);
    let secret = canary();
    let seen: Arc<Mutex<Vec<Recorded>>> = Arc::default();
    let record = Arc::clone(&seen);
    let echo = String::from_utf8(secret.clone()).unwrap();
    let handler: Handler = Arc::new(move |request| {
        record.lock().unwrap().push(request.clone());
        let body = json!({ "ok": true, "echoed": echo }).to_string();
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            body.into_bytes(),
        )
    });
    let api = serve(world.pki.server("127.0.0.1"), handler).await;

    let helper = world.start();
    let mut device = world.node.accept().await;
    assert!(device.bearer.starts_with(&support::cloud::canary_prefix()));
    assert_eq!(
        world.cloud.minted_for(&device.bearer),
        Some(seeded.identity_spki.clone())
    );
    let hello = device.frame("hello").await;
    assert_eq!(hello["body"]["gate_set"]["counter"], 1);
    assert_eq!(hello["body"]["paused"], false);
    let modes = bma_sandbox::modes().into_iter().map(|mode| mode.name());
    let offered = &hello["body"]["capabilities"]["sandbox"];
    assert_eq!(*offered, json!(modes.collect::<Vec<_>>()));

    let url = format!("https://127.0.0.1:{}/v1/thing", api.port());
    let call = http_exec(ORG_A, &seeded.vault, api.port(), &secret, "GET", &url, None);
    let reply = device.request(envelope("exec", call)).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let result = &reply["body"];
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(result["http"]["status"], 200);
    let body = URL_SAFE_NO_PAD
        .decode(result["body"]["inline_b64"].as_str().unwrap())
        .unwrap();
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("\"ok\":true"), "{text}");
    assert!(
        !reply
            .to_string()
            .contains(std::str::from_utf8(&secret).unwrap()),
        "{reply}"
    );
    assert!(result["redactions"].as_u64().unwrap() >= 1);

    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].bearer().map(str::as_bytes), Some(secret.as_slice()));
    }
    let status = helper.stop().await;
    assert!(status.success(), "{status:?}");
}
