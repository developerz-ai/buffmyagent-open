//! Attack: an agent writes the placeholder of a sealed field where no rule puts it, hoping the
//! executor fills the value in: in another body field, in a message, in the URL's path or query,
//! in another header, in a header's name, and in a call through another connection.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_placeholder_elsewhere`):
//! `X_SECRET_REFERENCE_INVALID` with the position that is allowed, nothing sent, and the agent's
//! text in no answer. Through another connection the name is not a sealed field of that item, so
//! it is sent as written and never filled. At the rule's own position the placeholder is
//! accepted and overwritten, and a plain field's placeholder is filled wherever it stands.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::canary::assert_absent;
use bma_redteam::forms::{TestField, form, form_call, made_up, seal_active};
use bma_redteam::managed_use::outcome;
use bma_redteam::testing::*;
use bma_vault::managed::FieldType;
use serde_json::{Value, json};

mod form_placeholder_elsewhere {
    use super::*;

    const HOST: &str = "https://api.example.com";
    const RULES: &str = r#"[
        {"kind":"json_body","pointer":"/auth/password","template":"{{password}}"},
        {"kind":"header","name":"x-api-key","template":"{{api_key}}"}
    ]"#;
    /// Text only the agent's request carries: it must be in no answer.
    const AGENT_TEXT: &str = "agent-wrote-this-around-the-marker";

    fn password() -> Vec<u8> {
        made_up(&["canary", "pass", "phrase", "not", "real"], 1)
    }

    fn api_key() -> Vec<u8> {
        made_up(&["canary", "form", "value", "not", "real"], 2)
    }

    struct Case {
        two: TwoReplicas,
        api: Server,
        sealed: Value,
    }

    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[("content-type", "application/json")], &request.body)
    }

    async fn case() -> Case {
        let two = TwoReplicas::new();
        let api = two.upstream("api.example.com", BOUND_IP, echo).await;
        let (password, key) = (password(), api_key());
        let fields: [TestField<'_>; 3] = [
            ("api_key", "API key", FieldType::Token, Some(&key)),
            ("password", "Password", FieldType::Password, Some(&password)),
            ("username", "User", FieldType::Username, None),
        ];
        let plain = form(&fields, RULES, two.now());
        let sealed = seal_active(&two, &two.a, address(1, 7, 1), &plain).await;
        Case { two, api, sealed }
    }

    impl Case {
        fn call(&self, n: u64, path: &str, headers: &Value, body: &Value) -> Value {
            let url = format!("{HOST}{path}");
            let fields = json!({ "username": "ada" });
            let at = address(1, 7, 1);
            let mut call = form_call(n, self.two.now(), at, &self.sealed, ("POST", &url), &fields);
            call["request"]["headers"] = headers.clone();
            with_body(call, body.to_string().as_bytes())
        }
    }

    fn json_headers() -> Value {
        json!([["content-type", "application/json"]])
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sealed_placeholder_outside_its_rule_refuses_the_call() {
        let case = case().await;
        let marker = "{{password}}";
        let wrapped = format!("{AGENT_TEXT} {marker}");
        let attacks: Vec<(&str, String, Value, Value)> = vec![
            (
                "another body field",
                "/login".into(),
                json_headers(),
                json!({ "note": wrapped }),
            ),
            (
                "a message",
                "/messages".into(),
                json_headers(),
                json!({ "text": wrapped, "to": "x" }),
            ),
            (
                "a deeper pointer",
                "/login".into(),
                json_headers(),
                json!({ "auth": { "pass": marker } }),
            ),
            (
                "an object key",
                "/login".into(),
                json_headers(),
                json!({ marker: AGENT_TEXT }),
            ),
            (
                "the path",
                format!("/{AGENT_TEXT}/{marker}"),
                json_headers(),
                json!({}),
            ),
            (
                "the path, escaped",
                format!("/{AGENT_TEXT}/%7B%7Bpassword%7D%7D"),
                json_headers(),
                json!({}),
            ),
            (
                "the query",
                format!("/login?q={marker}&t={AGENT_TEXT}"),
                json_headers(),
                json!({}),
            ),
            (
                "another header",
                "/login".into(),
                json!([["content-type", "application/json"], ["x-note", wrapped]]),
                json!({}),
            ),
        ];
        for (n, (what, path, headers, body)) in (1u64..).zip(attacks) {
            let replica = if n.is_multiple_of(2) {
                &case.two.a
            } else {
                &case.two.b
            };
            let result = replica.exec(&case.call(n, &path, &headers, &body)).await;
            let text = result.to_string();
            assert_eq!(
                outcome(&result),
                Err("X_SECRET_REFERENCE_INVALID".to_owned()),
                "{what}: {text}"
            );
            // It says what it refused and where the field may stand, by the rule's own position.
            assert_eq!(result["meta"]["field"], "password", "{what}: {text}");
            let allowed = json!(["json:/auth/password"]);
            assert_eq!(result["meta"]["allowed"], allowed, "{what}: {text}");
            assert!(result["meta"]["at"].is_string(), "{what}: {text}");
            assert!(
                !text.contains(AGENT_TEXT),
                "{what}: the agent's text is in the answer"
            );
            assert_absent(text.as_bytes(), &password());
        }
        assert_eq!(case.api.requests().len(), 0, "a refused call was sent");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn at_its_rule_the_placeholder_is_overwritten_and_a_plain_one_is_filled() {
        let case = case().await;
        let body = json!({ "auth": { "password": "{{password}}", "user": "{{username}}" } });
        let result = case
            .two
            .a
            .exec(&case.call(1, "/login/{{username}}", &json_headers(), &body))
            .await;
        assert_eq!(outcome(&result), Ok(()), "{result}");
        let sent = case.api.requests();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].target, "/login/ada");
        let received: Value = serde_json::from_slice(&sent[0].body).unwrap();
        let typed = String::from_utf8(password()).unwrap();
        assert_eq!(
            received,
            json!({ "auth": { "password": typed, "user": "ada" } })
        );
        let key = String::from_utf8(api_key()).unwrap();
        assert_eq!(sent[0].header("x-api-key"), Some(key.as_str()));
        // A marker in a header a rule writes is the caller's copy of that header: dropped, and
        // the rule's own value is what is sent.
        let headers = json!([
            ["content-type", "application/json"],
            ["x-api-key", "{{password}}"]
        ]);
        let result = case
            .two
            .b
            .exec(&case.call(2, "/login", &headers, &body))
            .await;
        assert_eq!(outcome(&result), Ok(()), "{result}");
        let sent = case.api.requests();
        assert_eq!(sent[1].header("x-api-key"), Some(key.as_str()));
        assert_eq!(sent[1].headers_named("x-api-key"), 1);
        // The host echoed the body: the sealed value is scrubbed from the answer.
        let answer = bma_redteam::answers::inline_body(&result);
        assert_absent(&answer, &password());
        assert_absent(result.to_string().as_bytes(), &password());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn through_another_connection_the_name_is_text_and_nothing_fills_it() {
        let case = case().await;
        // A connection with no secret, bound to the same host by its row.
        let org = address(1, 7, 1).org;
        let url = format!("{HOST}/notes");
        let mut call = exec_request(1, case.two.now(), org, "POST", &url);
        call["request"]["headers"] = json_headers();
        let call = with_body(call, br#"{"text":"{{password}} {{api_key}}"}"#);
        let result = case.two.b.exec(&call).await;
        assert_eq!(outcome(&result), Ok(()), "{result}");
        let sent = case.api.requests();
        assert_eq!(sent[0].body, br#"{"text":"{{password}} {{api_key}}"}"#);
        for value in [password(), api_key()] {
            assert_absent(&sent[0].body, &value);
        }
    }
}
