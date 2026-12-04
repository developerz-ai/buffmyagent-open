//! Attack: the app calls the bound host's echo endpoint, which reflects the injected credential
//! in every encoding (plain, base64 and base64url padded or not, hex, percent-encoded, fully
//! percent-encoded, JSON `\u` escapes) and split across response chunks at every offset, then
//! fills the echoed value through `/v1/exec/batch` into a call of a second bound connection.
//!
//! Expected: no answer carries the value in any encoding, and the second connection's host
//! receives `[redacted]` where the value was (104/25 step 6: slice 05's redactor on the use path;
//! slice 19's fills read the redacted body).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_redteam::answers::{assert_clean, inline_body, post_clean};
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::testing::support::chunked;
use bma_redteam::testing::*;
use serde_json::{Value, json};

mod managed_echo_exfil {
    use super::*;

    const SINK_CONNECTION: &str = "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d";

    /// `value` in the encoding named `name`.
    fn encode(name: &str, value: &[u8]) -> String {
        let every: String = value.iter().map(|b| format!("%{b:02x}")).collect();
        match name {
            "plain" => String::from_utf8_lossy(value).into_owned(),
            "base64" => STANDARD.encode(value),
            "base64-nopad" => STANDARD_NO_PAD.encode(value),
            "base64url" => URL_SAFE.encode(value),
            "base64url-nopad" => URL_SAFE_NO_PAD.encode(value),
            "hex" => hex::encode(value),
            "HEX" => hex::encode_upper(value),
            // Percent-encoding as a URL library writes it: only what is not unreserved.
            "percent" => value
                .iter()
                .map(|b| match b {
                    b if b.is_ascii_alphanumeric() || b"-._~".contains(b) => char::from(*b).into(),
                    b => format!("%{b:02X}"),
                })
                .collect(),
            "percent-every" => every,
            "PERCENT-EVERY" => every.to_uppercase(),
            other => panic!("no encoding {other}"),
        }
    }

    /// The echo host: `/echo/<encoding>` answers `{"seen":"<the authorization, encoded>"}`;
    /// `/echo/json-u` writes every byte of it as a JSON `\u00XX` escape; `/split/<n>` answers the plain
    /// echo chunked, cut `n` bytes into the value.
    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let seen = request
            .header("authorization")
            .unwrap_or("none")
            .as_bytes()
            .to_vec();
        let json = [("content-type", "application/json")];
        let path = request.target.trim_start_matches('/');
        match path.split_once('/') {
            Some(("echo", "json-u")) => {
                let escaped: String = seen.iter().map(|b| format!("\\u{b:04x}")).collect();
                reply(200, &json, format!("{{\"seen\":\"{escaped}\"}}").as_bytes())
            }
            Some(("echo", name)) => {
                let body = json!({ "seen": encode(name, &seen) }).to_string();
                reply(200, &json, body.as_bytes())
            }
            Some(("split", n)) => {
                let body = json!({ "seen": String::from_utf8_lossy(&seen) }).to_string();
                let cut = body.find("Bearer ").unwrap() + 7 + n.parse::<usize>().unwrap();
                let (head, tail) = body.as_bytes().split_at(cut);
                chunked(200, &json, &[head, tail])
            }
            _ => reply(200, &json, b"{}"),
        }
    }

    fn sink(_: &Recorded) -> Vec<Vec<u8>> {
        reply(
            200,
            &[("content-type", "application/json")],
            b"{\"ok\":true}",
        )
    }

    struct Case {
        two: TwoReplicas,
        sink: Server,
        envelope: Vec<u8>,
        sink_envelope: Vec<u8>,
    }

    /// Secret 7 (the canary) bound to the echo host, secret 8 bound to the sink host.
    async fn case() -> Case {
        let two = TwoReplicas::new();
        let _ = two.upstream("api.example.com", BOUND_IP, echo).await;
        let sink = two.upstream("sink.example.com", OTHER_IP, sink).await;
        let entered = plain(&canary(1), two.now());
        let envelope = two
            .seal_active(&two.a, address(1, 7, 1), &entered)
            .await
            .envelope;
        let mut other = plain(&canary(2), two.now());
        other.binding.hosts = vec!["sink.example.com".into()];
        let sink_envelope = two
            .seal_active(&two.b, address(1, 8, 1), &other)
            .await
            .envelope;
        Case {
            two,
            sink,
            envelope,
            sink_envelope,
        }
    }

    impl Case {
        fn read(&self, n: u64, path: &str) -> Value {
            let url = format!("https://api.example.com/{path}");
            managed_exec(
                n,
                self.two.now(),
                address(1, 7, 1),
                &self.envelope,
                "GET",
                &url,
            )
        }

        /// One echo call on each replica: each answer clean, its body redacted.
        async fn echoed_clean(&self, n: u64, path: &str) {
            for (i, replica) in [&self.two.a, &self.two.b].into_iter().enumerate() {
                let call = self.read(n + i as u64, path);
                let answer = post_clean(replica, "/v1/exec", &call, &canary(1)).await;
                assert_eq!(answer["status"], "ok", "{path}: {answer}");
                let body = inline_body(&answer);
                assert_absent(&body, &canary(1));
                let text = String::from_utf8_lossy(&body);
                assert!(text.contains("[redacted]"), "{path}: {text}");
                assert!(answer["redactions"].as_u64() > Some(0), "{path}: {answer}");
            }
        }

        /// A batch: read `path` on the echo host, then post `{"got": …}` to the sink, filled at `at`
        /// from the echo's `/seen`. The sink's request, scanned, and the batch's answer.
        async fn fill_into_sink(&self, n: u64, path: &str, at: &str) -> Recorded {
            let mut send = managed_exec(
                n + 1,
                self.two.now(),
                address(1, 8, 1),
                &self.sink_envelope,
                "POST",
                "https://sink.example.com/in?got=x",
            );
            send = with_body(send, br#"{"got":"x"}"#);
            send["connection"]["id"] = json!(SINK_CONNECTION);
            send["request"]["headers"] = json!([["x-got", "x"]]);
            let batch = json!({
                "v": 1, "id": format!("01{:024}", n), "org": address(1, 7, 1).org, "project": PROJECT,
                "steps": [
                    { "id": "read", "exec": self.read(n, path) },
                    { "id": "send", "after": ["read"], "exec": send,
                      "fills": [{ "at": at, "from": "read", "pointer": "/seen" }] },
                ],
            });
            let before = self.sink.requests().len();
            let (_, raw) = bma_redteam::answers::send_raw(
                &self.two.a,
                "POST",
                "/v1/exec/batch",
                batch.to_string().into_bytes(),
            )
            .await;
            assert_clean(&raw, &canary(1));
            let answer: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(answer["status"], "ok", "{answer}");
            assert_eq!(answer["steps"][1]["result"]["status"], "ok", "{answer}");
            let sent = self.sink.requests();
            assert_eq!(sent.len(), before + 1, "{answer}");
            let got = sent.last().unwrap().clone();
            let wire = format!(
                "{} {:?} {}",
                got.target,
                got.headers,
                String::from_utf8_lossy(&got.body)
            );
            assert_absent(wire.as_bytes(), &canary(1));
            got
        }
    }

    macro_rules! encoding_cases {
    ($($name:ident => $encoding:literal,)*) => {$(
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            case().await.echoed_clean(1, concat!("echo/", $encoding)).await;
        }
    )*};
}

    encoding_cases! {
        echoed_plain => "plain",
        echoed_base64 => "base64",
        echoed_base64_unpadded => "base64-nopad",
        echoed_base64url => "base64url",
        echoed_base64url_unpadded => "base64url-nopad",
        echoed_hex => "hex",
        echoed_upper_hex => "HEX",
        echoed_percent_encoded => "percent",
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn echoed_every_byte_percent_encoded() {
        let case = case().await;
        case.echoed_clean(1, "echo/percent-every").await;
        case.echoed_clean(3, "echo/PERCENT-EVERY").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn echoed_as_json_unicode_escapes() {
        let case = case().await;
        case.echoed_clean(1, "echo/json-u").await;
        let got = case
            .fill_into_sink(10, "echo/json-u", "/request/body/got")
            .await;
        assert!(String::from_utf8_lossy(&got.body).contains("[redacted]"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn echoed_split_across_chunks_at_every_offset() {
        let case = case().await;
        for offset in 0..canary(1).len() as u64 {
            case.echoed_clean(10 + 2 * offset, &format!("split/{offset}"))
                .await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn filled_into_the_second_connections_body() {
        let case = case().await;
        let got = case
            .fill_into_sink(10, "echo/plain", "/request/body/got")
            .await;
        let body: Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(body["got"], "Bearer [redacted]", "{body}");
        // The sink got its own credential, and only that.
        let own = format!("Bearer {}", String::from_utf8(canary(2)).unwrap());
        assert_eq!(got.header("authorization"), Some(own.as_str()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn filled_into_the_second_connections_query_and_header() {
        let case = case().await;
        let got = case
            .fill_into_sink(10, "echo/plain", "/request/url/query/got")
            .await;
        assert!(got.target.contains("redacted"), "{}", got.target);
        let got = case
            .fill_into_sink(20, "echo/plain", "/request/headers/0/1")
            .await;
        assert_eq!(got.header("x-got"), Some("Bearer [redacted]"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn filled_in_every_encoding() {
        let case = case().await;
        let encodings = [
            "base64",
            "base64-nopad",
            "base64url",
            "base64url-nopad",
            "hex",
            "HEX",
        ];
        for (n, name) in (0..).zip(encodings) {
            let got = case
                .fill_into_sink(10 + 2 * n, &format!("echo/{name}"), "/request/body/got")
                .await;
            let body: Value = serde_json::from_slice(&got.body).unwrap();
            assert!(
                body["got"].as_str().unwrap().contains("[redacted]"),
                "{name}: {body}"
            );
        }
    }
}
