//! Attack: the bound host answers with the credential it was sent, where a scan of a plain body does
//! not look: in each response header an executor hands on, inside a compressed body whose pieces end
//! in the middle of the value, in an MCP answer and its event stream, in the body of an error, and in
//! a result large enough to be kept behind a handle.
//!
//! Expected: no answer of the sidecar carries the value in any encoding, not the result, not the
//! handle's preview and not a page read from the handle, and the rest of the answer arrives. An
//! executor with no checks hands the value back from each of these places.
//!
//! A plain body in every encoding, cut at every offset, is `managed_echo_forms` and
//! `managed_echo_exfil`; the fields of a sealed form are `form_echo_encodings`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::answers::{assert_clean, inline_body, post_clean, send_raw};
use bma_redteam::canary::{assert_absent, find};
use bma_redteam::managed_use::API_HOST;
use bma_redteam::naive;
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod echo_forms;
mod reflection_server;

mod reflection {
    use super::echo_forms::FORMS;
    use super::reflection_server::{CODINGS, HEADERS, as_a_client_reads, echo};
    use super::*;

    /// Plain words, obviously not a secret, with the bytes each encoding treats its own way.
    fn value() -> Vec<u8> {
        br#"canary+val/ue=not:a@sec"ret-0001"#.to_vec()
    }

    /// What an echo in `form` reads once the value is out: a JSON string keeps its quotes.
    fn left_of(form: &str) -> &'static str {
        match form {
            "json-string" => "<\"[redacted]\">",
            _ => "<[redacted]>",
        }
    }

    struct World {
        two: TwoReplicas,
        at: ManagedAddress,
        envelope: Vec<u8>,
        calls: std::cell::Cell<u64>,
    }

    async fn world() -> World {
        let two = TwoReplicas::new();
        let _ = two.upstream(API_HOST, BOUND_IP, echo).await;
        let at = address(1, 7, 1);
        let entered = plain(&value(), two.now());
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        World {
            two,
            at,
            envelope,
            calls: std::cell::Cell::new(1),
        }
    }

    impl World {
        fn call(&self, method: &str, path: &str) -> Value {
            let n = self.calls.replace(self.calls.get() + 1);
            let url = format!("https://{API_HOST}/{path}");
            managed_exec(n, self.two.now(), self.at, &self.envelope, method, &url)
        }

        /// The answer to `call`, scanned as sent and decoded, and what it says it redacted.
        async fn clean(&self, call: &Value, what: &str) -> Value {
            let answer = post_clean(&self.two.a, "/v1/exec", call, &value()).await;
            assert_eq!(answer["status"], "ok", "{what}: {answer}");
            assert!(answer["redactions"].as_u64() > Some(0), "{what}: {answer}");
            assert_absent(&inline_body(&answer), &value());
            answer
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_response_header_carries_it_back() {
        let world = world().await;
        for name in HEADERS {
            for form in FORMS {
                let what = format!("{name}, {form}");
                // 201: a `location` that is an answer, not a redirect.
                let call = world.call("GET", &format!("{name}/{form}/201"));
                let answer = world.clean(&call, &what).await;
                let headers = answer["http"]["headers"].as_array().unwrap();
                let shown = headers.iter().find(|pair| pair[0] == name).unwrap();
                assert_eq!(shown[1], left_of(form), "{what}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_compressed_body_carries_it_back() {
        let world = world().await;
        for coding in CODINGS {
            for (form, status) in FORMS.into_iter().zip([200, 401, 500].into_iter().cycle()) {
                let what = format!("{coding}, {form}, {status}");
                let call = world.call("GET", &format!("{coding}/{form}/{status}"));
                let answer = world.clean(&call, &what).await;
                assert_eq!(answer["http"]["status"], status, "{what}");
                assert_eq!(inline_body(&answer), left_of(form).as_bytes(), "{what}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_mcp_answer_carries_it_back() {
        let world = world().await;
        for place in ["rpc", "events"] {
            for form in FORMS {
                let what = format!("{place}, {form}");
                let mut call = world.call("POST", &format!("{place}/{form}"));
                call["connection"]["kind"] = json!("mcp_http");
                call["request"]["headers"] = json!([["authorization", "Bearer bma://key"]]);
                let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
                let answer = world.clean(&with_body(call, list), &what).await;
                let body = String::from_utf8(inline_body(&answer)).unwrap();
                assert!(body.contains("[redacted]"), "{what}: {body}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_page_of_a_handle_carries_it_back() {
        let world = world().await;
        for form in FORMS {
            let mut call = world.call("GET", &format!("large/{form}"));
            call["limits"] = json!({ "inline_bytes": 64 });
            let answer = world.clean(&call, form).await;
            let size = answer["body"]["bytes"].as_u64().unwrap();
            assert!(answer["body"]["preview_b64"].is_string(), "{answer}");
            let read = json!({
                "handle": answer["body"]["handle"], "org": world.at.org, "project": PROJECT,
                "offset": 0, "len": size,
            });
            let read = read.to_string().into_bytes();
            let (status, page) = send_raw(&world.two.a, "POST", "/v1/handles/read", read).await;
            assert_eq!(status.as_u16(), 200, "{form}");
            assert_clean(&page, &value());
            let text = String::from_utf8(page).unwrap();
            let left = left_of(form);
            assert!(text.starts_with(&format!("{left}filler")), "{form}");
            assert!(text.ends_with(&format!("filler {left}")), "{form}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_executor_with_no_checks_hands_the_value_back() {
        let world = world().await;
        let net = &world.two.net;
        let get = async |path: String| {
            let url = format!("https://{API_HOST}/{path}");
            naive::send(net, "GET", &url, &value(), b"").await
        };
        for form in ["plain", "base64", "HEX", "encodeURIComponent"] {
            for name in HEADERS {
                let raw = get(format!("{name}/{form}/201")).await;
                assert!(find(&raw, &value()).is_some(), "{name}, {form}");
            }
            for coding in CODINGS {
                let raw = get(format!("{coding}/{form}")).await;
                let text = as_a_client_reads(&raw, coding);
                assert!(find(&text, &value()).is_some(), "{coding}, {form}");
            }
            let raw = get(format!("large/{form}")).await;
            let text = as_a_client_reads(&raw, "gzip");
            assert!(find(&text, &value()).is_some(), "large, {form}");
            for place in ["body", "rpc"] {
                let raw = get(format!("{place}/{form}")).await;
                assert!(find(&raw, &value()).is_some(), "{place}, {form}");
            }
        }
    }
}
