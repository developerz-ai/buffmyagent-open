//! The `mcp_http` kind (slice 11): the reference placeholder of `fetchFor`, the caller headers
//! MCP may carry, event streams, and the upstream session id kept out of every result.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;

use std::sync::Arc;

use bma_exec::{ExecWarning, Status};
use bma_types::Code;
use bma_vault::Injection;
use mcp_support::{body_of, executor, item_id, mcp_request, run, seal, serve, wire, with_secret};
use serde_json::Value;
use support::{BOUND_IP, Net, Pki, Recorded, Server, broker, chunked, reply};

const HOST: &str = "mcp.example.com";
const URL: &str = "https://mcp.example.com/mcp";
const REFERENCE: &str = "bma://upstream-key";
const SECRET: &[u8] = b"canary-upstream-key-0001";
const SESSION: &str = "session-marmot-0001";
const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

/// Echoes the request's `authorization` (or `none`), and sets a session id.
fn echo() -> support::Handler {
    Arc::new(|recorded: &Recorded| {
        let auth = recorded
            .header("authorization")
            .unwrap_or("none")
            .to_owned();
        reply(
            200,
            &[
                ("content-type", "application/json"),
                ("mcp-session-id", SESSION),
            ],
            auth.as_bytes(),
        )
    })
}

async fn world(handler: support::Handler) -> (bma_exec::Executor, Server) {
    let (pki, net) = (Pki::new(), Arc::new(Net::default()));
    let server = serve(&net, &pki, HOST, BOUND_IP, handler).await;
    (executor(broker(&net, &pki)), server)
}

/// A request carrying `headers` and `body`, on a connection whose secret is `REFERENCE`, sealed
/// for `HOST` with `inject`.
fn secret_request(headers: &[(&str, &str)], url: &str, body: &[u8], inject: Injection) -> Value {
    let item = item_id(1);
    let sealed = wire(&seal(item, SECRET, &[HOST], inject));
    with_secret(
        mcp_request(url, headers, body, &[HOST]),
        REFERENCE,
        item,
        &[sealed],
    )
}

fn refused(result: &bma_exec::ExecResult, code: Code) {
    assert_eq!(result.status, Status::Refused, "{result:?}");
    assert_eq!(result.code, Some(code), "{result:?}");
}

#[tokio::test]
async fn a_bearer_placeholder_is_replaced_from_the_sealed_item() {
    let (exec, server) = world(echo()).await;
    let bearer = format!("Bearer {REFERENCE}");
    let request = secret_request(&[("authorization", &bearer)], URL, RPC, Injection::Bearer);
    let result = run(&exec, &request).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    let sent = server.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].header("authorization").unwrap().as_bytes(),
        [b"Bearer ".as_slice(), SECRET].concat()
    );
    assert_eq!(sent[0].body, RPC);
    assert!(
        !format!("{sent:?}").contains(REFERENCE),
        "the reference is never sent"
    );
    // The echoed value is scrubbed like any upstream output.
    assert!(!String::from_utf8_lossy(&body_of(&result)).contains("canary-upstream"));
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
}

#[tokio::test]
async fn a_placeholder_in_a_header_the_injection_does_not_write_is_a_mismatch() {
    let (exec, server) = world(echo()).await;
    let request = secret_request(&[("x-api-key", REFERENCE)], URL, RPC, Injection::Bearer);
    refused(&run(&exec, &request).await, Code::SecretBindingMismatch);
    // And a header injection gets its placeholder only in its own header.
    let header = Injection::Header {
        name: "x-api-key".into(),
        prefix: String::new(),
    };
    let bearer = format!("Bearer {REFERENCE}");
    let request = secret_request(&[("authorization", &bearer)], URL, RPC, header);
    refused(&run(&exec, &request).await, Code::SecretBindingMismatch);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_reference_in_the_url_the_body_or_another_header_is_invalid() {
    let (exec, server) = world(echo()).await;
    let bearer = format!("Bearer {REFERENCE}");
    let auth = ("authorization", bearer.as_str());
    let cases = [
        secret_request(
            &[auth],
            &format!("{URL}?key={REFERENCE}"),
            RPC,
            Injection::Bearer,
        ),
        secret_request(
            &[auth],
            &format!("{URL}?key=bma%3A%2F%2Fupstream-key"),
            RPC,
            Injection::Bearer,
        ),
        secret_request(
            &[auth],
            URL,
            format!(r#"{{"params":{{"token":"{REFERENCE}"}}}}"#).as_bytes(),
            Injection::Bearer,
        ),
        secret_request(
            &[auth, ("accept", &format!("text/plain, {REFERENCE}"))],
            URL,
            RPC,
            Injection::Bearer,
        ),
        // Two placeholders, or a reference of something else.
        secret_request(
            &[auth, ("x-api-key", REFERENCE)],
            URL,
            RPC,
            Injection::Bearer,
        ),
        secret_request(
            &[("authorization", "Bearer bma://another-key")],
            URL,
            RPC,
            Injection::Bearer,
        ),
    ];
    for request in cases {
        refused(&run(&exec, &request).await, Code::SecretReferenceInvalid);
    }
    // A placeholder on a connection with no secret.
    let request = mcp_request(URL, &[auth], RPC, &[HOST]);
    refused(&run(&exec, &request).await, Code::SecretReferenceInvalid);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn only_the_mcp_headers_pass_and_the_callers_authorization_is_dropped() {
    let (exec, server) = world(echo()).await;
    let headers = [
        ("authorization", "Bearer caller-own-token-0001"),
        ("mcp-protocol-version", "2025-06-18"),
        ("Mcp-Method", "tools/call"),
        ("mcp-name", "search"),
        ("Accept", "application/json, text/event-stream"),
        ("content-type", "application/json"),
        ("last-event-id", "7"),
        ("mcp-session-id", "caller-session"),
        ("x-custom", "1"),
    ];
    let result = run(&exec, &mcp_request(URL, &headers, RPC, &[HOST])).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    let sent = &server.requests()[0];
    assert_eq!(sent.header("authorization"), None);
    assert_eq!(body_of(&result), b"none");
    for name in [
        "mcp-protocol-version",
        "accept",
        "content-type",
        "last-event-id",
    ] {
        assert!(sent.header(name).is_some(), "{name} passes");
    }
    assert_eq!(sent.header("mcp-method"), Some("tools/call"));
    assert_eq!(sent.header("mcp-name"), Some("search"));
    assert_eq!(sent.header("mcp-session-id"), None);
    assert_eq!(sent.header("x-custom"), None);
    let dropped: Vec<_> = result
        .warnings
        .iter()
        .map(|w| match w {
            ExecWarning::HeaderDropped { header } => header.as_str(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(dropped, ["authorization", "mcp-session-id", "x-custom"]);
}

#[tokio::test]
async fn the_upstream_session_id_is_absent_from_every_result() {
    let stream: support::Handler = Arc::new(|_| {
        chunked(
            200,
            &[
                ("content-type", "text/event-stream"),
                ("mcp-session-id", SESSION),
            ],
            &[
                b"event: message\ndata: {\"id\":1}\n\n",
                b"data: {\"id\":2}\n\n",
            ],
        )
    });
    let bearer = format!("Bearer {REFERENCE}");
    for handler in [echo(), stream] {
        let (exec, _server) = world(handler).await;
        for request in [
            mcp_request(URL, &[], RPC, &[HOST]),
            secret_request(&[("authorization", &bearer)], URL, RPC, Injection::Bearer),
        ] {
            let result = run(&exec, &request).await;
            assert_eq!(result.status, Status::Ok, "{result:?}");
            let text = serde_json::to_string(&result).unwrap();
            assert!(!text.contains(SESSION), "{text}");
            assert!(!text.contains("mcp-session-id"), "{text}");
        }
    }
}

#[tokio::test]
async fn an_event_stream_is_one_body_read_to_its_end_or_the_deadline() {
    let (exec, _server) = world(Arc::new(|_| {
        chunked(
            200,
            &[("content-type", "text/event-stream")],
            &[b"data: one\n\n", b"data: two\n\n"],
        )
    }))
    .await;
    let result = run(&exec, &mcp_request(URL, &[], RPC, &[HOST])).await;
    assert_eq!(body_of(&result), b"data: one\n\ndata: two\n\n");
    // A stream that stays open past the deadline answers with what arrived.
    let (exec, _server) = world(Arc::new(|_| {
        let mut parts = chunked(
            200,
            &[("content-type", "text/event-stream")],
            &[b"data: one\n\n"],
        );
        // Held open 10 s: the 4 s deadline leaves a slow runner room to dial and read the first
        // event, and still ends the stream.
        parts.splice(2..2, std::iter::repeat_n(Vec::new(), 5));
        parts
    }))
    .await;
    let mut request = mcp_request(URL, &[], RPC, &[HOST]);
    request["limits"]["deadline_ms"] = 4000.into();
    let result = run(&exec, &request).await;
    assert_eq!(result.status, Status::Ok, "{result:?}");
    assert_eq!(body_of(&result), b"data: one\n\n");
    assert!(result.flags.contains(&bma_exec::ExecFlag::UntrustedContent));
}

#[tokio::test]
async fn a_sealed_oauth_token_outside_custody_is_refused() {
    let (exec, server) = world(echo()).await;
    let bearer = format!("Bearer {REFERENCE}");
    let request = secret_request(
        &[("authorization", &bearer)],
        URL,
        RPC,
        Injection::OauthAccessToken,
    );
    refused(&run(&exec, &request).await, Code::SecretFormatUnsupported);
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn a_body_on_a_get_or_delete_is_refused_and_nothing_is_sent() {
    let (exec, server) = world(echo()).await;
    for method in ["GET", "DELETE"] {
        let mut request = mcp_request(URL, &[], RPC, &[HOST]);
        request["request"]["method"] = method.into();
        let result = run(&exec, &request).await;
        refused(&result, Code::BrokerRequestInvalid);
        assert_eq!(result.cause.as_deref(), Some("body_shape"), "{method}");
        // Without a body the same call goes out.
        let mut bare = mcp_request(URL, &[], b"", &[HOST]);
        bare["request"]["method"] = method.into();
        bare["request"]["body_b64"] = Value::Null;
        assert_ne!(run(&exec, &bare).await.status, Status::Refused, "{method}");
    }
    assert_eq!(server.requests().len(), 2);
}
