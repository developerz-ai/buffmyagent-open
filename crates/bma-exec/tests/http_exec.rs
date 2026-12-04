//! The `http` kind end to end, on the broker's scripted network: the step order, the sealed
//! binding before any injection, inline bodies and handles.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod exec_support;

use std::str::FromStr;
use std::sync::Arc;

use bma_exec::{BodyResult, HandleOwner, HandleSink, MemoryHandles, Status};
use bma_types::{Code, OrgId};
use bma_vault::Injection;
use exec_support::{
    ORG, OTHER_PROJECT, PROJECT, bytes, decode, executor, executor_with, http_request, item_id,
    sealed_value, with_secret,
};
use serde_json::json;
use support::{BOUND_IP, Net, Pki, Server, broker, reply, single};

const SECRET: &[u8] = b"canary-exec-bearer-0001";

/// Echoes the `authorization` header it received, 401 without one.
fn echo_auth() -> support::Handler {
    Arc::new(|recorded| match recorded.header("authorization") {
        Some(value) => reply(200, &[("content-type", "text/plain")], value.as_bytes()),
        None => reply(401, &[], b"no credential"),
    })
}

fn secret_request(url: &str, sealed_hosts: &[&str], row_hosts: &[&str]) -> serde_json::Value {
    let item = item_id(1);
    let items = vec![sealed_value(item, SECRET, sealed_hosts, Injection::Bearer)];
    with_secret(http_request(url, row_hosts), item, items)
}

#[tokio::test]
async fn the_executor_injects_and_the_answer_carries_no_bearer() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let request = secret_request("https://api.example.com/v1/me", &["api.example.com"], &[]);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    let http = result.http.as_ref().unwrap();
    assert_eq!(http.status, 200);
    let Some(BodyResult::Inline { inline_b64 }) = &result.body else {
        panic!("inline body expected: {result:?}");
    };
    let body = decode(inline_b64);
    assert_eq!(body, b"Bearer [redacted]");
    assert!(result.redactions >= 1);
    let text = serde_json::to_string(&result).unwrap();
    assert!(!text.contains("canary-exec-bearer"));
    assert_eq!(result.request_hash.as_ref().map(String::len), Some(64));
    let seen = server.requests();
    assert_eq!(
        seen[0].header("authorization"),
        Some("Bearer canary-exec-bearer-0001")
    );
}

/// Host A on the URL, host B in the sealed binding: refused at step 5, before anything is
/// injected or dialed.
#[tokio::test]
async fn a_sealed_binding_elsewhere_refuses_before_any_dial() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let request = secret_request("https://api.example.com/v1", &["b.example.com"], &[]);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HostNotBound));
    assert_eq!(result.status, Status::Refused);
    assert_eq!(server.connections(), 0);
    assert!(net.dialed.lock().unwrap().is_empty());
    assert!(server.requests().is_empty());
}

/// The row naming host A while the sealed binding says B is refused as a mismatch: the row can
/// never widen or move what was sealed.
#[tokio::test]
async fn a_row_that_disagrees_with_the_sealed_binding_is_refused() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let request = secret_request(
        "https://api.example.com/v1",
        &["b.example.com"],
        &["api.example.com"],
    );
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::SecretBindingMismatch));
    assert_eq!(server.connections(), 0);
}

/// Step 2 runs before step 4: an invalid URL is the answer even for a revoked secret.
#[tokio::test]
async fn the_url_is_checked_before_the_secret() {
    let (net, pki, _server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut request = secret_request("https://exa mple.com/", &["api.example.com"], &[]);
    request["connection"]["secret"]["revoked"] = json!(true);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HostUrlInvalid));
    // The same request with a valid URL is refused by the revocation.
    let mut request = secret_request("https://api.example.com/", &["api.example.com"], &[]);
    request["connection"]["secret"]["revoked"] = json!(true);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::SecretRevoked));
}

#[tokio::test]
async fn a_large_body_becomes_a_handle_that_pages_back() {
    let big: Vec<u8> = (0..40 * 1024).map(|i| b'a' + (i % 26) as u8).collect();
    let body = big.clone();
    let (net, pki, _server) = single(Arc::new(move |_| {
        reply(200, &[("content-type", "application/octet-stream")], &body)
    }))
    .await;
    let handles = Arc::new(MemoryHandles::new());
    let exec = executor_with(broker(&net, &pki), "replica-a", handles.clone());
    let request = http_request("https://api.example.com/big", &["api.example.com"]);
    let result = exec.run_json(&bytes(&request)).await;
    let Some(BodyResult::Handle {
        handle,
        replica,
        bytes: size,
        content_type,
        preview_b64,
    }) = result.body
    else {
        panic!("handle expected: {result:?}");
    };
    assert!(handle.starts_with("h_") && handle.len() == 28);
    assert_eq!(replica, "replica-a");
    assert_eq!(size, big.len() as u64);
    assert_eq!(content_type.as_deref(), Some("application/octet-stream"));
    assert_eq!(decode(&preview_b64), big[..2048]);
    let owner = HandleOwner {
        org: OrgId::from_str(ORG).unwrap(),
        project: PROJECT.into(),
        session: None,
    };
    let mut read = Vec::new();
    loop {
        let page = handles
            .read(
                &owner,
                &handle,
                read.len() as u64,
                16 * 1024,
                exec_support::NOW,
            )
            .unwrap();
        if page.is_empty() {
            break;
        }
        read.extend_from_slice(&page);
    }
    assert_eq!(read, big);
    // Another project of the same org reads nothing, with the unknown-handle answer.
    let other = HandleOwner {
        project: OTHER_PROJECT.into(),
        ..owner.clone()
    };
    assert_eq!(
        handles.read(&other, &handle, 0, 10, exec_support::NOW),
        Err(Code::BrokerHandleNotFound)
    );
    // After ten minutes it is gone.
    assert_eq!(
        handles.read(&owner, &handle, 0, 10, exec_support::NOW + 600),
        Err(Code::BrokerHandleNotFound)
    );
}

#[tokio::test]
async fn a_connection_without_a_secret_bound_to_a_refuses_b_without_a_dial() {
    let pki = Pki::new();
    let server = Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        echo_auth(),
    )
    .await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .answer("b.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    let exec = executor(broker(&net, &pki), "replica-a");
    let request = http_request("https://b.example.com/", &["api.example.com"]);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HostNotBound));
    assert_eq!(net.lookups.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(net.dialed.lock().unwrap().is_empty());
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn an_upstream_error_status_is_ok_with_the_status_set() {
    let (net, pki, _server) = single(Arc::new(|_| reply(503, &[], b"busy"))).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let request = http_request("https://api.example.com/", &["api.example.com"]);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.status, Status::Ok);
    assert_eq!(result.http.unwrap().status, 503);
}

#[tokio::test]
async fn a_scope_refusal_comes_before_the_secret() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut request = secret_request("https://api.example.com/admin", &["api.example.com"], &[]);
    request["connection"]["scope"] = json!({ "path_prefixes": ["/v1"] });
    request["connection"]["secret"]["revoked"] = json!(true);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HostPathNotAllowed));
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn an_open_fetch_and_a_reserved_kind_are_not_served_yet() {
    let (net, pki, _server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let mut request = http_request("https://api.example.com/", &[]);
    request["connection"]["open"] = json!(true);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HelperUnsupported));
    let mut request = http_request("https://api.example.com/", &["api.example.com"]);
    request["connection"]["kind"] = json!("imap");
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::HelperUnsupported));
}

#[tokio::test]
async fn an_oauth_token_item_is_never_sent_by_the_http_kind() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    let item = item_id(1);
    let items = vec![sealed_value(
        item,
        SECRET,
        &["api.example.com"],
        Injection::OauthAccessToken,
    )];
    let request = with_secret(http_request("https://api.example.com/", &[]), item, items);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::SecretFormatUnsupported));
    assert_eq!(server.connections(), 0);
}

/// Review round 4 (2): a body on a safe method has no defined meaning. An upstream may act on
/// it, or read it as the start of the next request on a pooled connection. Refused at once: the
/// revoked secret is never resolved.
#[tokio::test]
async fn a_body_on_a_get_head_or_options_is_refused_before_the_secret() {
    let (net, pki, server) = single(echo_auth()).await;
    let exec = executor(broker(&net, &pki), "replica-a");
    for method in ["GET", "HEAD", "OPTIONS"] {
        let mut request = secret_request("https://api.example.com/v1", &["api.example.com"], &[]);
        request["request"]["method"] = json!(method);
        request["request"]["body_b64"] = json!("REVMRVRFIC94IEhUVFAvMS4xDQpYOiA");
        request["connection"]["secret"]["revoked"] = json!(true);
        let result = exec.run_json(&bytes(&request)).await;
        assert_eq!(result.code, Some(Code::BrokerRequestInvalid), "{method}");
        assert_eq!(result.cause.as_deref(), Some("body_shape"), "{method}");
    }
    // A write may carry one: it gets as far as the secret.
    let mut request = secret_request("https://api.example.com/v1", &["api.example.com"], &[]);
    request["request"]["method"] = json!("POST");
    request["request"]["body_b64"] = json!("e30");
    request["connection"]["secret"]["revoked"] = json!(true);
    let result = exec.run_json(&bytes(&request)).await;
    assert_eq!(result.code, Some(Code::SecretRevoked));
    assert_eq!(server.connections(), 0);
}
