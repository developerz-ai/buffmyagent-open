//! Attack: the bound host of a sealed form echoes each sealed field back, so the app (or the
//! agent) reads it out of the result: in base64, hex, percent-encoded, JSON-escaped, as a page,
//! a form field or a URL writes it, cut across
//! two response chunks, one line of a multi-line key alone, and the one-time code of the call
//! with the codes before and after it.
//!
//! Expected (plan 104 slice 27, "Tests to add", `form_echo_encodings`): none reaches a result.
//! Every sealed field of the item is scrubbed, whether a rule sent it in this call or not.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bma_broker::totp::{Algorithm, Params, codes_around, decode_seed};
use bma_redteam::answers::{assert_clean, inline_body, send_raw};
use bma_redteam::canary::assert_absent;
use bma_redteam::forms::{TestField, form, form_call, made_up, seal_active};
use bma_redteam::testing::support::chunked;
use bma_redteam::testing::*;
use bma_vault::managed::FieldType;
use serde_json::{Value, json};

mod form_echo_encodings {
    use super::*;

    const RULES: &str = r#"[
        {"kind":"header","name":"x-api-key","template":"{{api_key}}"},
        {"kind":"basic","username":"username","password":"password"},
        {"kind":"totp","seed":"otp_seed","into":"code","digits":6,"period":30,"algorithm":"SHA1"},
        {"kind":"header","name":"x-otp","template":"{{code}}"}
    ]"#;
    const FORMS: [&str; 16] = [
        "plain",
        "base64",
        "base64-nopad",
        "base64url",
        "base64url-nopad",
        "hex",
        "HEX",
        "percent-every",
        "PERCENT-EVERY",
        "json-u",
        "json-string",
        "html",
        "html-numeric",
        "form-field",
        "encodeURIComponent",
        "encodeURI",
    ];
    /// A base32 seed of plain letters: 20 bytes once decoded.
    const SEED_TEXT: &str = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U";

    fn encode(name: &str, bytes: &[u8]) -> String {
        let each = |one: fn(u8) -> String| bytes.iter().map(|b| one(*b)).collect::<String>();
        match name {
            "plain" => String::from_utf8_lossy(bytes).into_owned(),
            "base64" => STANDARD.encode(bytes),
            "base64-nopad" => STANDARD_NO_PAD.encode(bytes),
            "base64url" => URL_SAFE.encode(bytes),
            "base64url-nopad" => URL_SAFE_NO_PAD.encode(bytes),
            "hex" => hex::encode(bytes),
            "HEX" => hex::encode_upper(bytes),
            "percent-every" => each(|b| format!("%{b:02x}")),
            "PERCENT-EVERY" => each(|b| format!("%{b:02X}")),
            "json-u" => each(|b| format!("\\u{b:04x}")),
            "json-string" => serde_json::to_string(&String::from_utf8_lossy(bytes)).unwrap(),
            "html" => page(bytes, "&quot;", "&#x27;"),
            "html-numeric" => page(bytes, "&#34;", "&#39;"),
            "form-field" => each(|b| match b {
                b' ' => "+".to_owned(),
                _ => unless(b, b"*-._"),
            }),
            "encodeURIComponent" => each(|b| unless(b, b"-_.!~*'()")),
            "encodeURI" => each(|b| unless(b, b"-_.!~*'();/?:@&=+$,#")),
            other => panic!("no encoding {other}"),
        }
    }

    /// `byte` as it is when it is a letter, a digit or one of `kept`, else `%XX`.
    fn unless(byte: u8, kept: &[u8]) -> String {
        if byte.is_ascii_alphanumeric() || kept.contains(&byte) {
            char::from(byte).to_string()
        } else {
            format!("%{byte:02X}")
        }
    }

    /// The text as a page writes it, the quotes as `double` and `single`.
    fn page(bytes: &[u8], double: &str, single: &str) -> String {
        let text = String::from_utf8_lossy(bytes).replace('&', "&amp;");
        let text = text.replace('<', "&lt;").replace('>', "&gt;");
        text.replace('"', double).replace('\'', single)
    }

    /// The sealed values of the form, by the name the echo paths use.
    fn values() -> BTreeMap<&'static str, Vec<u8>> {
        let line = |n: u32| made_up(&["canary", "key", "line", "not", "a", "real", "key"], n);
        let key_file = [line(1), line(2), line(3)].join(&b"\n"[..]);
        BTreeMap::from([
            (
                "api_key",
                made_up(&["canary", "form", "value", "not", "real"], 1),
            ),
            (
                "password",
                made_up(
                    &["canary+pass/phrase=not:real", "\"it's\\ blue & green!"],
                    2,
                ),
            ),
            ("signing_key", key_file),
            ("key_line", line(2)),
            ("otp_seed", SEED_TEXT.as_bytes().to_vec()),
        ])
    }

    /// `/<name>/<form>` answers that value in that form; `/<name>/<form>/<n>` cut in two chunks
    /// `n` bytes in. `code-1`, `code` and `code+1` are the one-time codes around the call.
    fn echo(known: BTreeMap<String, Vec<u8>>) -> impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync {
        move |request: &Recorded| {
            let mut parts = request.target.trim_start_matches('/').split('/');
            let name = parts.next().unwrap_or_default();
            let form = parts.next().unwrap_or("plain");
            let value = match name {
                // What this call really carried, read off the request.
                "sent-key" => request
                    .header("x-api-key")
                    .unwrap_or("none")
                    .as_bytes()
                    .to_vec(),
                "sent-code" => request
                    .header("x-otp")
                    .unwrap_or("none")
                    .as_bytes()
                    .to_vec(),
                "sent-basic" => request
                    .header("authorization")
                    .unwrap_or("none")
                    .as_bytes()
                    .to_vec(),
                other => known.get(other).cloned().unwrap_or_default(),
            };
            let body = encode(form, &value);
            let text = [("content-type", "text/plain")];
            match parts.next().and_then(|n| n.parse::<usize>().ok()) {
                Some(cut) => {
                    let (head, tail) = body.as_bytes().split_at(cut.min(body.len()));
                    chunked(200, &text, &[head, tail])
                }
                None => reply(200, &text, body.as_bytes()),
            }
        }
    }

    struct Case {
        two: TwoReplicas,
        api: Server,
        sealed: Value,
        secrets: Vec<Vec<u8>>,
        calls: std::cell::Cell<u64>,
    }

    async fn case() -> Case {
        let two = TwoReplicas::new();
        let values = values();
        let seed = decode_seed(SEED_TEXT.as_bytes()).unwrap();
        let params = Params {
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        };
        let codes = codes_around(&seed, two.now(), params).unwrap();
        let mut known: BTreeMap<String, Vec<u8>> = values
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect();
        for (name, code) in ["code-1", "code", "code+1"].iter().zip(&codes) {
            known.insert((*name).to_owned(), code.as_bytes().to_vec());
        }
        let secrets: Vec<Vec<u8>> = known.values().cloned().collect();
        let api = two.upstream("api.example.com", BOUND_IP, echo(known)).await;
        let fields: [TestField<'_>; 5] = [
            (
                "api_key",
                "API key",
                FieldType::Token,
                Some(&values["api_key"]),
            ),
            (
                "otp_seed",
                "Setup code",
                FieldType::TotpSeed,
                Some(&values["otp_seed"]),
            ),
            (
                "password",
                "Password",
                FieldType::Password,
                Some(&values["password"]),
            ),
            (
                "signing_key",
                "Signing key",
                FieldType::KeyFile,
                Some(&values["signing_key"]),
            ),
            ("username", "User", FieldType::Username, None),
        ];
        let plain = form(&fields, RULES, two.now());
        let sealed = seal_active(&two, &two.a, address(1, 7, 1), &plain).await;
        Case {
            two,
            api,
            sealed,
            secrets,
            calls: std::cell::Cell::new(1),
        }
    }

    impl Case {
        /// One call: the raw answer, and its body decoded, carry no sealed value in any form.
        async fn clean(&self, path: &str) -> Vec<u8> {
            let n = self.calls.replace(self.calls.get() + 1);
            let url = format!("https://api.example.com/{path}");
            let fields = json!({ "username": "ada" });
            let at = address(1, 7, 1);
            let call = form_call(n, self.two.now(), at, &self.sealed, ("GET", &url), &fields);
            let replica = if n.is_multiple_of(2) {
                &self.two.a
            } else {
                &self.two.b
            };
            let (_, raw) =
                send_raw(replica, "POST", "/v1/exec", call.to_string().into_bytes()).await;
            let result: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(result["status"], "ok", "{path}: {result}");
            for secret in &self.secrets {
                assert_clean(&raw, secret);
            }
            inline_body(&result)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_sealed_field_comes_back_in_any_encoding() {
        let case = case().await;
        for name in ["api_key", "password", "signing_key", "key_line", "otp_seed"] {
            for form in FORMS {
                let body = case.clean(&format!("{name}/{form}")).await;
                assert!(
                    String::from_utf8_lossy(&body).contains("[redacted]"),
                    "{name}/{form}: nothing was redacted"
                );
            }
        }
        // The host really got the values: the calls above were credentialed.
        let sent = case.api.requests();
        let key = String::from_utf8(values()["api_key"].clone()).unwrap();
        assert_eq!(sent[0].header("x-api-key"), Some(key.as_str()));
        assert!(
            sent[0]
                .header("authorization")
                .unwrap()
                .starts_with("Basic ")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_cut_across_two_chunks_does_not_come_back() {
        let case = case().await;
        for name in ["api_key", "password", "key_line"] {
            for form in ["plain", "base64", "hex", "percent-every", "json-u"] {
                let length = encode(form, &values()[name]).len();
                for cut in [1, length / 2, length - 1] {
                    case.clean(&format!("{name}/{form}/{cut}")).await;
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_one_time_code_and_its_neighbours_do_not_come_back() {
        let case = case().await;
        for name in [
            "code-1",
            "code",
            "code+1",
            "sent-code",
            "sent-key",
            "sent-basic",
        ] {
            for form in ["plain", "base64", "hex", "json-u"] {
                let body = case.clean(&format!("{name}/{form}")).await;
                assert!(
                    String::from_utf8_lossy(&body).contains("[redacted]"),
                    "{name}/{form}: nothing was redacted: {}",
                    String::from_utf8_lossy(&body)
                );
            }
        }
        // The code the host received is the current one.
        let sent = case.api.requests();
        let code = sent[0].header("x-otp").unwrap().as_bytes().to_vec();
        assert_eq!(code.len(), 6);
        assert_absent(&case.clean("sent-code/plain").await, &code);
    }
}
