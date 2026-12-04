//! The helper's admission ledger (`consumed.redb`) releases a request id only when the executor
//! refused the call before it wrote anything upstream: an open breaker here. The retry that
//! refusal asks for is admitted, not `X_BROKER_REQUEST_REPLAYED`. Any other refusal keeps the id.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_approval::Ledger;
use bma_capability::Cancel;
use bma_daemon::EnrolmentCtx;
use bma_daemon::admit::id_key;
use bma_daemon::dispatch::handle;
use bma_vault::hpke::{Decapsulator, PublicKeyBytes};
use bma_vault::{Injection, ItemBinding};
use serde_json::{Value, json};
use support::exec::{CONNECTION, ITEM, PERSON, PROJECT, nonce, now, sealed, ulid, writers};
use support::{ORG_A, World, frame};

/// A GET to `127.0.0.1:port` with a bearer bound there, on the connection marked local.
fn http_exec(vault: &PublicKeyBytes, port: u16) -> Value {
    let binding = ItemBinding {
        hosts: vec!["127.0.0.1".into()],
        ports: vec![port],
        allow_private: true,
        database: None,
    };
    let item = sealed(
        ORG_A,
        vault,
        b"not-a-real-token-001",
        binding,
        Injection::Bearer,
    );
    json!({
        "v": 1, "id": ulid(), "org": ORG_A,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION, "kind": "http", "scope": {},
            "hosts": ["127.0.0.1"], "ports": [port],
            "secret": { "reference": "bma://api-key", "item": ITEM, "fallback": [], "revoked": false, "expires_at": null }
        },
        "items": [item],
        "request": { "method": "GET", "url": format!("https://127.0.0.1:{port}/v1"), "headers": [] },
        "limits": {},
        "nonce": nonce(),
        "exp": now() + 300
    })
}

async fn exec(ctx: &std::sync::Arc<EnrolmentCtx>, body: &Value) -> Value {
    handle(ctx, frame("exec", body.clone()), Cancel::never()).await
}

fn recorded(ctx: &EnrolmentCtx, body: &Value) -> bool {
    let id = body["id"].as_str().unwrap();
    ctx.trust().ledger().seen(&id_key(id)).unwrap()
}

/// The result's code: a refused `exec` is still an `exec.result`, with its code in the body.
fn code(reply: &Value) -> &str {
    reply["body"]["code"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn a_call_the_breaker_refused_is_released_and_its_retry_is_admitted() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let ctx = world.open("acme");
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    // A port bound and never listened on, held for the whole test: every dial is refused, and
    // no other socket can take it (a released port could be reused, even as a dial's own source).
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = held.local_addr().unwrap().port();
    for _ in 0..5 {
        let body = http_exec(&vault, port);
        let reply = exec(&ctx, &body).await;
        assert_eq!(code(&reply), "X_HOST_UNREACHABLE", "{reply}");
        // A refusal that is neither a full pool nor an open breaker keeps its id.
        assert!(recorded(&ctx, &body));
        let again = exec(&ctx, &body).await;
        assert_eq!(code(&again), "X_BROKER_REQUEST_REPLAYED", "{again}");
    }
    let body = http_exec(&vault, port);
    let open = exec(&ctx, &body).await;
    assert_eq!(code(&open), "X_HOST_TIMEOUT", "{open}");
    assert_eq!(open["body"]["meta"]["breaker"], json!(true), "{open}");
    assert!(
        !recorded(&ctx, &body),
        "the breaker sent nothing: the id is released"
    );
    let retried = exec(&ctx, &body).await;
    assert_ne!(code(&retried), "X_BROKER_REQUEST_REPLAYED", "{retried}");
    assert_eq!(code(&retried), "X_HOST_TIMEOUT", "{retried}");
}
