//! Attack: as `managed_echo_exfil`, with a value chosen against the redactor instead of for it.
//! The value holds the bytes each encoding treats its own way (`+/=:@`, reserved in a URL; `"`
//! and `\`, escaped in a JSON string), the host echoes the value alone behind 0, 1 and 2 other
//! bytes (the three alignments of base64 inside a longer text), and it cuts every encoded form
//! across two response chunks.
//!
//! Expected: no answer carries the value in any of those forms (104/25 step 6). Review round 2
//! (B6): the first suite's value had only unreserved bytes, so its "percent-encoded" echo was
//! the plain one, its base64 echoes sat at one alignment, and only the plain form was split.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_redteam::answers::{inline_body, post_clean};
use bma_redteam::canary::assert_absent;
use bma_redteam::testing::support::chunked;
use bma_redteam::testing::*;

mod managed_echo_forms {
    use super::*;

    /// Plain words, obviously not a secret, with every byte kind the encodings tell apart.
    fn value() -> Vec<u8> {
        br#"canary+val/ue=not:a@sec"ret\0001"#.to_vec()
    }

    const FORMS: [&str; 13] = [
        "plain",
        "base64",
        "base64-nopad",
        "base64url",
        "base64url-nopad",
        "hex",
        "HEX",
        "percent",
        "PERCENT",
        "percent-every",
        "PERCENT-EVERY",
        "json-u",
        "json-string",
    ];

    fn encode(name: &str, bytes: &[u8]) -> String {
        let each = |one: fn(u8) -> String| bytes.iter().map(|b| one(*b)).collect::<String>();
        let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
        match name {
            "plain" => String::from_utf8_lossy(bytes).into_owned(),
            "base64" => STANDARD.encode(bytes),
            "base64-nopad" => STANDARD_NO_PAD.encode(bytes),
            "base64url" => URL_SAFE.encode(bytes),
            "base64url-nopad" => URL_SAFE_NO_PAD.encode(bytes),
            "hex" => hex::encode(bytes),
            "HEX" => hex::encode_upper(bytes),
            // As a URL library writes it: only what is not unreserved.
            "percent" | "PERCENT" => bytes
                .iter()
                .map(|b| match (unreserved(*b), name) {
                    (true, _) => char::from(*b).to_string(),
                    (false, "percent") => format!("%{b:02x}"),
                    (false, _) => format!("%{b:02X}"),
                })
                .collect(),
            "percent-every" => each(|b| format!("%{b:02x}")),
            "PERCENT-EVERY" => each(|b| format!("%{b:02X}")),
            "json-u" => each(|b| format!("\\u{b:04x}")),
            // As a JSON serializer writes it: only what a string must escape.
            "json-string" => serde_json::to_string(&String::from_utf8_lossy(bytes)).unwrap(),
            other => panic!("no encoding {other}"),
        }
    }

    /// `/<prefix>/<form>` answers the injected value behind `prefix` other bytes, in that form;
    /// `/<prefix>/<form>/<n>` the same, cut into two chunks `n` bytes in.
    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let header = request.header("authorization").unwrap_or("none");
        let secret = header.trim_start_matches("Bearer ").as_bytes();
        let mut parts = request.target.trim_start_matches('/').split('/');
        let prefix: usize = parts.next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let form = parts.next().unwrap_or("plain");
        let body = encode(form, &[&b"<>"[..prefix], secret].concat());
        let text = [("content-type", "text/plain")];
        match parts.next().and_then(|n| n.parse::<usize>().ok()) {
            Some(cut) => {
                let (head, tail) = body.as_bytes().split_at(cut.min(body.len()));
                chunked(200, &text, &[head, tail])
            }
            None => reply(200, &text, body.as_bytes()),
        }
    }

    struct Case {
        two: TwoReplicas,
        envelope: Vec<u8>,
        calls: std::cell::Cell<u64>,
    }

    async fn case() -> Case {
        let two = TwoReplicas::new();
        let _ = two.upstream("api.example.com", BOUND_IP, echo).await;
        let entered = plain(&value(), two.now());
        let sealed = two.seal_active(&two.a, address(1, 7, 1), &entered).await;
        Case {
            two,
            envelope: sealed.envelope,
            calls: std::cell::Cell::new(1),
        }
    }

    impl Case {
        /// One call: the answer carries the value in no form, and says it redacted.
        async fn clean(&self, path: &str) {
            let n = self.calls.replace(self.calls.get() + 1);
            let url = format!("https://api.example.com/{path}");
            let at = address(1, 7, 1);
            let call = managed_exec(n, self.two.now(), at, &self.envelope, "GET", &url);
            let replica = if n.is_multiple_of(2) {
                &self.two.a
            } else {
                &self.two.b
            };
            let answer = post_clean(replica, "/v1/exec", &call, &value()).await;
            assert_eq!(answer["status"], "ok", "{path}: {answer}");
            let body = inline_body(&answer);
            assert_absent(&body, &value());
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("[redacted]"), "{path}: {text}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_form_at_every_alignment() {
        let case = case().await;
        for form in FORMS {
            for prefix in 0..3 {
                case.clean(&format!("{prefix}/{form}")).await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_form_cut_across_two_chunks() {
        let case = case().await;
        for form in FORMS {
            let length = encode(form, &value()).len();
            // Every fifth offset: coprime with the 3, 4 and 6 characters the forms step by.
            for cut in (1..length).step_by(5) {
                case.clean(&format!("0/{form}/{cut}")).await;
            }
        }
    }
}
