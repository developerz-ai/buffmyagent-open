//! Signed gates on the kinds the payments tests do not cover: an `mcp_http` call through a
//! managed secret, and an `mcp_http` call whose secret is a custodied OAuth token set, which
//! takes its gates from the connector's binding item.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_sidecar::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

const MCP_HOST: &str = "mcp.example.com";
const MCP_URL: &str = "https://mcp.example.com/mcp";
const AUTH_HOST: &str = "auth.example.com";
const TOKEN_URL: &str = "https://auth.example.com/token";
const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay"}}"#;

fn ok(_: &Recorded) -> Vec<Vec<u8>> {
    reply(200, &[("content-type", "application/json")], b"{}")
}

fn reason(result: &Value) -> (&str, &str) {
    (
        result["code"].as_str().unwrap_or_default(),
        result["cause"].as_str().unwrap_or_default(),
    )
}

/// A secret for `hosts`, gated by `approver` for the class `payment`.
async fn gated(
    two: &TwoReplicas,
    at: ManagedAddress,
    hosts: &[&str],
    inject: Injection,
    approver: &Approver,
) -> Vec<u8> {
    let mut entered = plain(b"not-a-real-token-0001", two.now());
    entered.binding.hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
    entered.inject = inject;
    entered.tags = vec!["payments".into()];
    entered.signed_gates = Some(approver.gates(&["payment"]));
    two.seal_active(&two.a, at, &entered).await.envelope
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_http_call_through_a_gated_secret_needs_a_listed_proof() {
    let two = TwoReplicas::new();
    let mcp = two.upstream(MCP_HOST, BOUND_IP, ok).await;
    let (approver, stranger) = (Approver::new(3), Approver::new(9));
    let at = address(1, 7, 1);
    let envelope = gated(&two, at, &[MCP_HOST], Injection::Bearer, &approver).await;
    let call = |n: u64| {
        let mut call = managed_exec(n, two.now(), at, &envelope, "POST", MCP_URL);
        call["connection"]["kind"] = json!("mcp_http");
        with_body(call, RPC)
    };

    let refused = two.a.exec(&call(1)).await;
    assert_eq!(reason(&refused), ("X_HELPER_APPROVAL_REFUSED", "missing"));
    let mut consented = call(2);
    consented["consent"] = json!({ "confirmed_by_user": true, "attended": true });
    let refused = two.b.exec(&consented).await;
    assert_eq!(reason(&refused), ("X_HELPER_APPROVAL_REFUSED", "missing"));
    let mut forged = call(3);
    forged["approval"] = request_proof(&stranger, &forged);
    let refused = two.a.exec(&forged).await;
    assert_eq!(
        reason(&refused),
        ("X_HELPER_APPROVAL_REFUSED", "unknown_key")
    );
    assert!(mcp.requests().is_empty(), "a refused call was sent");

    let mut approved = call(4);
    approved["approval"] = request_proof(&approver, &approved);
    let result = two.b.exec(&approved).await;
    assert_eq!(result["status"], "ok", "{result}");
    assert_eq!(mcp.requests().len(), 1);
    // The proof is spent: the same message on the other replica is refused.
    let replayed = two.a.exec(&approved).await;
    assert_eq!(replayed["code"], "X_HELPER_APPROVAL_REFUSED", "{replayed}");
    assert_eq!(mcp.requests().len(), 1);
}

fn provider(_: &Recorded) -> Vec<Vec<u8>> {
    // Plain words, passed as values: a literal beside these keys reads as a credential to a scanner.
    let (access, refresh) = ("quiver-marmot-0001", "lantern-otter-0001");
    let answer = json!({
        "access_token": access, "token_type": "Bearer", "expires_in": 3600,
        "refresh_token": refresh,
    });
    reply(
        200,
        &[("content-type", "application/json")],
        answer.to_string().as_bytes(),
    )
}

/// The token set is sealed by the sidecar with no gates of its own. The gates of a call that
/// uses it are the ones sealed into the connector's binding item, which the app cannot change.
#[tokio::test(flavor = "multi_thread")]
async fn a_custodied_oauth_token_is_gated_by_its_binding_items_signed_gates() {
    let two = TwoReplicas::new();
    let _auth = two.upstream(AUTH_HOST, OTHER_IP, provider).await;
    let mcp = two.upstream(MCP_HOST, BOUND_IP, ok).await;
    let (approver, stranger) = (Approver::new(3), Approver::new(9));
    let at = address(1, 30, 1);
    let hosts = [AUTH_HOST, MCP_HOST];
    let envelope = gated(&two, at, &hosts, Injection::OauthAccessToken, &approver).await;
    let binding = json!({
        "reference": "bma://oauth-binding", "item": at.secret,
        "items": [managed_item(at, &envelope)],
    });
    let exchange = json!({
        "v": 1, "org": at.org, "connection": CONNECTION, "attempt": "attempt-0001",
        "token_endpoint": TOKEN_URL, "resource": MCP_URL, "code": "code-otter-0001",
        "verifier": "verifier-0123456789-0123456789-0123456789-abc",
        "redirect_uri": "https://app.example.com/connectors/oauth/callback",
        "client_id": "https://app.example.com/oauth/client-metadata.json",
        "binding": binding,
    });
    let answer = two
        .a
        .outcome("/v1/oauth/exchange", &exchange)
        .await
        .unwrap();
    let secret_ref = answer["secret_ref"].as_str().unwrap().to_owned();
    let call = |n: u64| {
        let mut request = exec_request(n, two.now(), at.org, "POST", MCP_URL);
        request["actor"] = json!({
            "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api"
        });
        request["connection"]["kind"] = json!("mcp_http");
        request["connection"]["secret"] = json!({ "reference": secret_ref, "item": at.secret });
        request["items"] = json!([managed_item(at, &envelope)]);
        request["request"]["headers"] = json!([["authorization", format!("Bearer {secret_ref}")]]);
        with_body(request, RPC)
    };

    for (n, replica) in [(1, &two.a), (2, &two.b)] {
        let mut consented = call(n);
        consented["consent"] = json!({ "confirmed_by_user": true, "attended": true });
        let refused = replica.exec(&consented).await;
        assert_eq!(
            reason(&refused),
            ("X_HELPER_APPROVAL_REFUSED", "missing"),
            "{}: {refused}",
            replica.name
        );
    }
    // A proof by a key the binding item does not list.
    let mut forged = call(3);
    forged["actor"]["agent"] = json!(AGENT);
    forged["approval"] = request_proof(&stranger, &forged);
    let refused = two.a.exec(&forged).await;
    assert_eq!(refused["code"], "X_HELPER_APPROVAL_REFUSED", "{refused}");
    assert!(
        mcp.requests().is_empty(),
        "a refused call reached the server"
    );
}
