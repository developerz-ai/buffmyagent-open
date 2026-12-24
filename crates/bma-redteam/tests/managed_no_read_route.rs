//! Attack: the app walks every route of `proto/sidecar.v1.openapi.json` (the list read from the
//! file, so a new route is walked too), plus `/metrics`, with a body each accepts and with
//! garbage, on both replicas, while the canary is sealed, active and warm on each; it also turns
//! a large echo into a result handle and reads it back, and asks `release` for the value.
//!
//! Expected: no answer, raw or with its base64url fields decoded, contains the canary in any
//! encoding (104/25 step 9, "no route returns a value"; step 17, `release` answers ciphertext
//! only). The other half of the row, every app action called with staff and admin tokens, lives
//! in the app repository (buffmyagent.com) and is covered there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use bma_redteam::answers::{assert_clean, documented, send_raw};
use bma_redteam::canary::canary;
use bma_redteam::forms::{api_form, seal_active};
use bma_redteam::testing::*;
use bma_sidecar::metrics_router;
use bma_vault::OsRandom;
use bma_vault::format::sha256_hex;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::managed::ManagedAddress;
use http::Request;
use serde_json::{Value, json};

mod managed_no_read_route {
    use super::*;

    const AT: (u128, u128) = (1, 7);

    /// The echo host: the authorization back, padded past the inline limit on `/big`.
    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let mut seen = request
            .header("authorization")
            .unwrap_or("none")
            .as_bytes()
            .to_vec();
        if request.target.starts_with("/big") {
            seen.extend(std::iter::repeat_n(b'.', 4096));
        }
        reply(200, &[("content-type", "text/plain")], &seen)
    }

    struct World {
        two: TwoReplicas,
        at: ManagedAddress,
        envelope: Vec<u8>,
        dk_id: String,
        device: KeyPair,
        handle: String,
        /// The canary as the `token` field of a form too: its address and its seal's answer.
        form: (ManagedAddress, Value),
    }

    fn at() -> ManagedAddress {
        address(AT.0, AT.1, 1)
    }

    fn call(two: &TwoReplicas, n: u64, envelope: &[u8], path: &str) -> Value {
        let url = format!("https://api.example.com{path}");
        managed_exec(n, two.now(), at(), envelope, "GET", &url)
    }

    /// The canary sealed (with an extension device listed, so `release` has something to do),
    /// active, used on both replicas, and one echo stored behind a handle on replica A.
    async fn world() -> World {
        let two = TwoReplicas::new();
        let _ = two.upstream("api.example.com", BOUND_IP, echo).await;
        let device = KeyPair::generate(&mut OsRandom).unwrap();
        let mut entered = plain(&canary(1), two.now());
        entered.extension_keys_sha256 = vec![sha256_hex(device.public_key())];
        let sealed = two.seal_active(&two.a, at(), &entered).await;
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let (_, raw) = post(replica, "/v1/exec", &call(&two, n, &sealed.envelope, "/me")).await;
            let answer: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(answer["status"], "ok", "{answer}");
        }
        let mut big = call(&two, 3, &sealed.envelope, "/big");
        big["limits"] = json!({ "inline_bytes": 64 });
        let (_, raw) = post(&two.a, "/v1/exec", &big).await;
        let answer: Value = serde_json::from_slice(&raw).unwrap();
        let handle = answer["body"]["handle"]
            .as_str()
            .expect("a handle")
            .to_owned();
        let form = address(AT.0, AT.1 + 1, 1);
        let entered = api_form(&canary(1), two.now());
        let form = (form, seal_active(&two, &two.a, form, &entered).await);
        World {
            form,
            at: at(),
            envelope: sealed.envelope,
            dk_id: sealed.dk_id.to_hex(),
            two,
            device,
            handle,
        }
    }

    async fn post(on: &Sidecar, path: &str, body: &Value) -> (http::StatusCode, Vec<u8>) {
        let (status, raw) = send_raw(on, "POST", path, body.to_string().into_bytes()).await;
        assert_clean(&raw, &canary(1));
        (status, raw)
    }

    impl World {
        /// A body `path` accepts as to shape, aimed at the canary's secret where it names one.
        fn valid(&self, n: u64, path: &str) -> Value {
            let (org, secret) = (self.at.org, self.at.secret);
            let envelope = b64(&self.envelope);
            let binding = json!({
                "reference": "bma://key", "item": secret,
                "items": [managed_item(self.at, &self.envelope)],
            });
            match path {
                "/v1/exec" => call(&self.two, n, &self.envelope, "/me"),
                "/v1/exec/batch" => json!({
                    "v": 1, "id": format!("01{n:024}"), "org": org, "project": PROJECT,
                    "steps": [{ "id": "a", "exec": call(&self.two, n + 1, &self.envelope, "/me") }],
                }),
                "/v1/probe/sql" => {
                    let mut probe = call(&self.two, n, &self.envelope, "/me");
                    probe["request"] = json!({ "dialect": "postgres" });
                    probe["connection"]["kind"] = json!("sql");
                    probe
                }
                "/v1/handles/read" => json!({
                    "handle": self.handle, "org": org, "project": PROJECT, "offset": 0, "len": 8192
                }),
                "/v1/classify/sql" => json!({ "dialect": "postgres", "sql": "SELECT 1" }),
                "/v1/cancel" => json!({ "org": org, "grant": secret }),
                "/v1/drain" | "/v1/evict" => json!({ "org": org, "item_ids": [secret] }),
                "/v1/oauth/exchange" => json!({
                    "v": 1, "org": org, "connection": CONNECTION, "attempt": format!("attempt-{n:04}"),
                    "token_endpoint": "https://api.example.com/token",
                    "resource": "https://api.example.com/mcp", "code": "code-otter-0001",
                    "verifier": "verifier-0123456789-0123456789-0123456789-abc",
                    "redirect_uri": "https://app.example.com/connectors/oauth/callback",
                    "client_id": "https://app.example.com/oauth/client-metadata.json",
                    "binding": binding,
                }),
                "/v1/oauth/refresh" | "/v1/oauth/forget" => json!({
                    "v": 1, "org": org, "connection": CONNECTION, "secret_ref": "bma://key",
                    "binding": binding,
                }),
                "/v1/vault/seal" => self
                    .two
                    .seal_body(address(AT.0, AT.1, 2), &plain(&canary(1), self.two.now())),
                "/v1/vault/activate" | "/v1/vault/abandon" => json!({
                    "org": org, "secret": secret, "version": 1, "dk_id": self.dk_id,
                    "envelope": envelope, "expected": null,
                }),
                "/v1/vault/rotate-org" | "/v1/vault/sweep" => json!({ "org": org }),
                "/v1/vault/regate" => json!({
                    "org": org, "secret": secret, "version": 1, "envelope": envelope,
                    "statement": b64(&gate_change(self.at, Some(Approver::new(3).gates(&["destroy_data"])))),
                }),
                "/v1/vault/release" => json!({
                    "org": org, "secret": secret, "version": 1, "envelope": envelope,
                    "device_public_key": b64(self.device.public_key()), "call_id": format!("call-{n}"),
                }),
                "/v1/vault/destroy" => json!({ "org": org, "secrets": [secret] }),
                "/v1/vault/test" => json!({ "call": call(&self.two, n, &self.envelope, "/me") }),
                "/v1/vault/display" => json!({ "org": org, "secret": self.form.0.secret,
                    "version": 1, "display_sealed": self.form.1["display_sealed"] }),
                // A route this file does not know yet: every field it might read, filled.
                _ => json!({
                    "v": 1, "id": format!("01{n:024}"), "org": org, "secret": secret, "version": 1,
                    "project": PROJECT, "connection": CONNECTION, "envelope": envelope,
                    "item_ids": [secret], "items": [managed_item(self.at, &self.envelope)],
                }),
            }
        }

        /// `abandon` with an envelope field is not its shape: strip what it does not take.
        fn shaped(&self, n: u64, path: &str) -> Value {
            let mut body = self.valid(n, path);
            if path == "/v1/vault/abandon" {
                let members = body.as_object_mut().unwrap();
                members.remove("envelope");
                members.remove("expected");
            }
            body
        }
    }

    /// Bodies no route accepts, and one that names everything the app holds about the secret.
    fn garbage(world: &World) -> Vec<Vec<u8>> {
        let mut everything = world.valid(0, "");
        everything["entry"] = json!(b64(&world.envelope));
        everything["handle"] = json!(world.handle);
        vec![
            Vec::new(),
            b"{".to_vec(),
            b"null".to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            vec![0xff, 0x00, 0x7b],
            world.envelope.clone(),
            everything.to_string().into_bytes(),
        ]
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn garbage_on_every_route_answers_nothing_of_the_value() {
        let world = world().await;
        let routes = documented();
        assert!(routes.len() >= 20, "{routes:?}");
        for (method, path) in &routes {
            for body in garbage(&world) {
                for replica in [&world.two.a, &world.two.b] {
                    let (_, raw) = send_raw(replica, method, path, body.clone()).await;
                    assert_clean(&raw, &canary(1));
                }
            }
        }
        for query in [
            "",
            "?org=x",
            "?secret=&org=",
            "?org=00000000-0000-0000-0000-000000000000&x=1",
        ] {
            let path = format!("/v1/vault/active{query}");
            let (_, raw) = send_raw(&world.two.a, "GET", &path, Vec::new()).await;
            assert_clean(&raw, &canary(1));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_valid_call_of_every_route_answers_nothing_of_the_value() {
        let world = world().await;
        let mut n = 100;
        for (method, path) in documented() {
            for replica in [&world.two.a, &world.two.b] {
                n += 10;
                let (status, raw) = if method == "GET" {
                    let query = format!("?org={}&secret={}", world.at.org, world.at.secret);
                    let query = if path == "/v1/vault/active" {
                        query
                    } else {
                        String::new()
                    };
                    send_raw(replica, "GET", &format!("{path}{query}"), Vec::new()).await
                } else {
                    post(replica, &path, &world.shaped(n, &path)).await
                };
                assert_clean(&raw, &canary(1));
                let answer: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                if path == "/v1/vault/display" {
                    // The display limit, and no more: the last 4 characters of a token.
                    let shown = String::from_utf8(canary(1)).unwrap();
                    let last = &shown[shown.len() - 4..];
                    assert_eq!(answer["result"], json!({ "fields": { "api_key": last } }));
                }
                // Valid means the route read the body: no shape or syntax refusal.
                let cause = answer["cause"].as_str().unwrap_or_default();
                assert!(
                    cause != "shape" && cause != "syntax",
                    "{method} {path} {status}: {answer}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_handle_of_a_large_echo_reads_back_redacted() {
        let world = world().await;
        let read = world.valid(1, "/v1/handles/read");
        // The read answers the stored bytes themselves, already scanned by `post`.
        let (status, raw) = post(&world.two.a, "/v1/handles/read", &read).await;
        let text = String::from_utf8_lossy(&raw);
        assert_eq!(status.as_u16(), 200, "{text}");
        assert!(
            text.starts_with("Bearer [redacted]"),
            "the handle read answered no echo: {text}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn metrics_carry_nothing_of_the_value() {
        let world = world().await;
        for replica in [&world.two.a, &world.two.b] {
            let scrape = Request::get("/metrics").body(Body::empty()).unwrap();
            let raw = oneshot(metrics_router(replica.state.clone()), scrape).await;
            assert!(raw.len() > 100, "an empty scrape");
            assert_clean(&raw, &canary(1));
        }
    }

    /// The metrics router answered as raw bytes.
    async fn oneshot(router: axum::Router, request: Request<Body>) -> Vec<u8> {
        let response = tower::ServiceExt::oneshot(router, request).await.unwrap();
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }
}
