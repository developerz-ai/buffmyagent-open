//! Attack: a call through a sealed form whose rules do not fit the request, so the approval for
//! it is burnt and nothing is sent; and an MCP exchange through a sealed form, where the
//! placeholder of the credential is aimed at another header than the rule writes.
//!
//! Expected (plan 104 slice 27): a rule that cannot be placed refuses the call before the
//! approval is read, so the approval still releases the call it was given for. An MCP exchange
//! takes a placeholder in a header a rule writes, and only there (`X_SECRET_BINDING_MISMATCH`);
//! a rule that writes into the body is refused, since the body is the protocol's message
//! (`X_SECRET_FORMAT_UNSUPPORTED`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::forms::{BEARER_RULE, TestField, form, form_call, made_up, seal_active};
use bma_redteam::testing::*;
use bma_vault::managed::{FieldType, ManagedPlain};
use serde_json::{Value, json};

mod form_kinds {
    use super::*;

    const URL: &str = "https://api.example.com/mcp";
    const JSON: (&str, &str) = ("content-type", "application/json");
    const BODY_RULE: &str = r#"[{"kind":"json_body","pointer":"/key","template":"{{api_key}}"}]"#;

    fn key() -> Vec<u8> {
        made_up(&["canary", "form", "value", "not", "real"], 9)
    }

    fn entered(two: &TwoReplicas, rules: &str) -> ManagedPlain {
        let key = key();
        let fields: [TestField<'_>; 1] = [("api_key", "API key", FieldType::Token, Some(&key))];
        form(&fields, rules, two.now())
    }

    async fn api(two: &TwoReplicas) -> Server {
        let ok = |_: &Recorded| {
            reply(
                200,
                &[("content-type", "application/json")],
                br#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            )
        };
        two.upstream("api.example.com", BOUND_IP, ok).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_rule_that_does_not_fit_the_request_leaves_the_approval_unspent() {
        let two = TwoReplicas::new();
        let api = api(&two).await;
        let approver = Approver::new(3);
        let mut plain = entered(&two, BODY_RULE);
        plain.signed_gates = Some(approver.gates(&["destroy_data"]));
        let at = address(1, 7, 1);
        let sealed = seal_active(&two, &two.a, at, &plain).await;
        let call = |n: u64, body: &[u8]| {
            let call = form_call(n, two.now(), at, &sealed, ("POST", URL), &json!({}));
            let mut call = with_body(call, body);
            call["request"]["headers"] = json!([JSON]);
            call
        };
        // The proof is for the call with a JSON body. It is sent first with a body the rule
        // cannot write into: refused, and nothing of the approval is spent.
        let amount = br#"{"amount":1}"#;
        let mut good = call(2, amount);
        let context = context_of(&good, Some(&[]));
        let approved = bma_canon::http_request(&context, "POST", URL, &[JSON], amount);
        let proof = proof_of(&approver, &approved.unwrap());
        good["approval"] = proof.clone();
        for (n, body) in [(1, &b"not json"[..]), (3, b"[1]"), (4, b"")] {
            let mut bad = call(n, body);
            bad["approval"] = proof.clone();
            let result = two.a.exec(&bad).await;
            assert_eq!(result["code"], "X_BROKER_REQUEST_INVALID", "{result}");
            assert_eq!(result["meta"]["position"], "json:/key", "{result}");
        }
        assert!(api.requests().is_empty());
        let result = two.a.exec(&good).await;
        assert_eq!(result["status"], "ok", "{result}");
        assert_eq!(api.requests().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_mcp_exchange_takes_the_placeholder_where_a_rule_writes_and_nowhere_else() {
        let two = TwoReplicas::new();
        let api = api(&two).await;
        let (at, other) = (address(1, 7, 1), address(1, 8, 1));
        let sealed = seal_active(&two, &two.a, at, &entered(&two, BEARER_RULE)).await;
        let body_form = seal_active(&two, &two.a, other, &entered(&two, BODY_RULE)).await;
        let rpc = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let call = |n: u64, at, sealed: &Value, headers: Value| {
            let call = form_call(n, two.now(), at, sealed, ("POST", URL), &json!({}));
            let mut call = with_body(call, rpc);
            call["connection"]["kind"] = json!("mcp_http");
            call["request"]["headers"] = headers;
            call
        };
        let reference = |call: &Value| call["connection"]["secret"]["reference"].clone();
        let text = reference(&call(1, at, &sealed, json!([])));
        let text = text.as_str().unwrap();
        let elsewhere = call(1, at, &sealed, json!([["x-api-key", text]]));
        let result = two.a.exec(&elsewhere).await;
        assert_eq!(result["code"], "X_SECRET_BINDING_MISMATCH", "{result}");
        let result = two.a.exec(&call(2, other, &body_form, json!([]))).await;
        assert_eq!(result["code"], "X_SECRET_FORMAT_UNSUPPORTED", "{result}");
        assert!(api.requests().is_empty());
        let bearer = json!([["authorization", format!("Bearer {text}")]]);
        for (n, headers) in [(3, bearer), (4, json!([]))] {
            let result = two.a.exec(&call(n, at, &sealed, headers)).await;
            assert_eq!(result["status"], "ok", "{result}");
        }
        let expected = format!("Bearer {}", String::from_utf8(key()).unwrap());
        let sent = api.requests();
        assert_eq!(sent.len(), 2);
        for request in &sent {
            assert_eq!(request.header("authorization"), Some(expected.as_str()));
            assert_eq!(request.body, rpc);
        }
    }
}
