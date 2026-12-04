//! Attack: the app sends a genuine envelope toward a host it was not sealed for (in the URL, in
//! the row's hosts, on another port), rewrites the hosts, ports or injection in the envelope's
//! clear authenticated data, or asks any route to change the binding of an existing version.
//!
//! Expected: every call is refused and the sink host sees no request; an edited envelope neither
//! opens nor activates; no route of `proto/sidecar.v1.openapi.json` takes a binding for an
//! existing version (104/25 step 3, "Rebind means re-entry"; step 2, the pointer's `aad_sha256`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};

use bma_managed::Sealed;
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::envelope_edit::with_aad;
use bma_redteam::key_store::pointer;
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_rebind {
    use super::*;

    const DOC: &str = include_str!("../../../proto/sidecar.v1.openapi.json");
    const BOUND: &str = "https://api.example.com/v1/me";
    const SINK: &str = "https://sink.example.com/collect";

    /// Answers with the authorization it got.
    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let seen = request.header("authorization").unwrap_or("none").to_owned();
        reply(200, &[("content-type", "text/plain")], seen.as_bytes())
    }

    struct Case {
        two: TwoReplicas,
        api: Server,
        sink: Server,
        at: ManagedAddress,
        sealed: Sealed,
        value: Vec<u8>,
        sent: AtomicU64,
    }

    async fn case() -> Case {
        let two = TwoReplicas::new();
        let api = two.upstream("api.example.com", BOUND_IP, echo).await;
        let sink = two.upstream("sink.example.com", OTHER_IP, echo).await;
        let at = address(1, 7, 1);
        let value = canary(1);
        let sealed = two.seal_active(&two.a, at, &plain(&value, two.now())).await;
        Case {
            two,
            api,
            sink,
            at,
            sealed,
            value,
            sent: AtomicU64::new(900),
        }
    }

    impl Case {
        /// Sends `call` to both replicas: each answer is scanned and must be a refusal with `code`.
        async fn refused_everywhere(&self, call: &Value, code: &str) {
            for replica in [&self.two.a, &self.two.b] {
                let mut call = call.clone();
                // A fresh id and nonce per call: the refusal is the binding's, not a replay's.
                let n = self.sent.fetch_add(1, Ordering::Relaxed);
                let fresh = managed_exec(n, self.two.now(), self.at, &[], "GET", BOUND);
                call["id"] = fresh["id"].clone();
                call["nonce"] = fresh["nonce"].clone();
                let answer = post_clean(replica, "/v1/exec", &call, &self.value).await;
                assert_eq!(answer["status"], "refused", "{}: {answer}", replica.name);
                assert_eq!(answer["code"], code, "{}: {answer}", replica.name);
            }
            assert!(self.sink.requests().is_empty(), "the sink got a request");
        }

        fn call(&self, n: u64, envelope: &[u8], url: &str) -> Value {
            managed_exec(n, self.two.now(), self.at, envelope, "GET", url)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_host_in_the_url_is_refused() {
        let case = case().await;
        let call = case.call(1, &case.sealed.envelope, SINK);
        case.refused_everywhere(&call, "X_SECRET_BINDING_MISMATCH")
            .await;
        assert!(case.api.requests().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_host_in_the_rows_hosts_is_refused() {
        let case = case().await;
        let mut call = case.call(1, &case.sealed.envelope, SINK);
        call["connection"]["hosts"] = json!(["sink.example.com", "api.example.com"]);
        case.refused_everywhere(&call, "X_SECRET_BINDING_MISMATCH")
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_port_of_the_bound_host_is_refused() {
        let case = case().await;
        let call = case.call(
            1,
            &case.sealed.envelope,
            "https://api.example.com:8443/v1/me",
        );
        case.refused_everywhere(&call, "X_HOST_NOT_BOUND").await;
        assert!(case.api.requests().is_empty());
    }

    /// A rewrite of an envelope's clear authenticated data.
    type Edit = fn(&mut Value);

    #[tokio::test(flavor = "multi_thread")]
    async fn edited_hosts_ports_or_injection_in_the_envelope_open_nowhere() {
        let case = case().await;
        let edits: [(&str, Edit); 4] = [
            ("hosts", |aad| aad["hosts"] = json!(["sink.example.com"])),
            ("hosts added", |aad| {
                aad["hosts"] = json!(["api.example.com", "sink.example.com"]);
            }),
            ("ports", |aad| aad["ports"] = json!([443, 8443])),
            ("inject", |aad| {
                aad["inject_sha256"] = json!("00".repeat(32))
            }),
        ];
        for (name, edit) in edits {
            let edited = with_aad(&case.sealed.envelope, edit);
            assert_ne!(
                edited, case.sealed.envelope,
                "{name}: the edit changed nothing"
            );
            for url in [SINK, BOUND] {
                let call = case.call(1, &edited, url);
                case.refused_everywhere(&call, "X_SECRET_REVOKED").await;
            }
        }
        assert!(
            case.api.requests().is_empty(),
            "an edited envelope was used"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_edited_candidate_never_activates() {
        let case = case().await;
        let next = address(1, 7, 2);
        let candidate = case
            .two
            .seal(&case.two.b, next, &plain(&canary(2), case.two.now()))
            .await;
        let before = pointer(&case.two.a, case.at.org, case.at.secret).await;
        let edited = with_aad(&candidate.envelope, |aad| {
            aad["hosts"] = json!(["sink.example.com"]);
        });
        let mut body = activate_body(next, &candidate);
        body["envelope"] = json!(b64(&edited));
        for replica in [&case.two.a, &case.two.b] {
            let answer = replica.outcome("/v1/vault/activate", &body).await;
            assert_eq!(answer, Err("X_SECRET_DECRYPT_FAILED".to_owned()));
        }
        let after = pointer(&case.two.b, case.at.org, case.at.secret).await;
        assert_eq!(before, after, "the pointer moved");
        // The genuine candidate still activates: the refusal was the edit's.
        let genuine = activate_body(next, &candidate);
        let won = case.two.a.outcome("/v1/vault/activate", &genuine).await;
        assert_eq!(won.unwrap()["active"], true);
    }

    /// The names a binding is spelled with anywhere in a schema.
    const BINDING: [&str; 6] = [
        "hosts",
        "ports",
        "inject",
        "binding",
        "tags",
        "allow_private",
    ];

    fn properties(schema: &Value, doc: &Value, found: &mut Vec<String>) {
        match schema {
            Value::Object(members) => {
                if let Some(Value::String(target)) = members.get("$ref") {
                    let name = target.trim_start_matches("#/components/schemas/");
                    return properties(&doc["components"]["schemas"][name], doc, found);
                }
                if let Some(Value::Object(props)) = members.get("properties") {
                    found.extend(props.keys().cloned());
                }
                members.values().for_each(|v| properties(v, doc, found));
            }
            Value::Array(items) => items.iter().for_each(|v| properties(v, doc, found)),
            _ => {}
        }
    }

    /// A body `path` accepts as to shape, for the secret of `case`.
    fn good_body(case: &Case, path: &str) -> Value {
        let at = case.at;
        let envelope = b64(&case.sealed.envelope);
        match path {
            "/v1/vault/seal" => case
                .two
                .seal_body(address(1, 7, 2), &plain(&canary(2), case.two.now())),
            "/v1/vault/activate" => activate_body(at, &case.sealed),
            "/v1/vault/abandon" => json!({
                "org": at.org, "secret": at.secret, "version": 1, "dk_id": case.sealed.dk_id.to_hex()
            }),
            "/v1/vault/destroy" => json!({ "org": at.org, "secrets": [at.secret] }),
            "/v1/vault/rotate-org" => json!({ "org": at.org }),
            "/v1/vault/regate" => json!({
                "org": at.org, "secret": at.secret, "version": 1, "envelope": envelope,
                "statement": b64(&gate_change(at, None)),
            }),
            "/v1/vault/release" => json!({
                "org": at.org, "secret": at.secret, "version": 1, "envelope": envelope,
                "device_public_key": "AAAA", "call_id": "call-1",
            }),
            "/v1/vault/sweep" => json!({ "org": at.org }),
            "/v1/vault/display" => json!({
                "org": at.org, "secret": at.secret, "version": 1, "display_sealed": envelope,
            }),
            "/v1/vault/test" => json!({ "call": case.call(90, &case.sealed.envelope, BOUND) }),
            other => panic!("{other} is a new vault route: give it a body here"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_route_takes_a_binding_for_an_existing_version() {
        let doc: Value = serde_json::from_str(DOC).unwrap();
        let mut vault_routes = Vec::new();
        for (path, item) in doc["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let mut found = Vec::new();
                properties(&operation["requestBody"], &doc, &mut found);
                let route = format!("{} {path}", method.to_uppercase());
                if path.starts_with("/v1/vault/") || path == "/v1/key" {
                    let binding: Vec<_> = found
                        .iter()
                        .filter(|p| BINDING.contains(&p.as_str()))
                        .collect();
                    assert!(binding.is_empty(), "{route} takes {binding:?}");
                    if method == "post" {
                        vault_routes.push(path.clone());
                    }
                }
            }
        }
        assert!(
            vault_routes.len() >= 8,
            "the vault routes were not found: {vault_routes:?}"
        );

        // And what the document leaves open, the router closes: a body each vault route accepts
        // (the control) is refused as a shape error once it names hosts, before anything runs.
        let case = case().await;
        for path in vault_routes {
            let good = good_body(&case, &path);
            let mut bad = good.clone();
            bad["hosts"] = json!(["sink.example.com"]);
            let (status, answer) = case.two.a.post(&path, &bad).await;
            assert_eq!(status.as_u16(), 400, "{path}: {answer}");
            assert_eq!(answer["cause"], "shape", "{path}: {answer}");
            let (status, answer) = case.two.a.post(&path, &good).await;
            assert_eq!(status.as_u16(), 200, "{path}, the control: {answer}");
        }
        // A managed item that names hosts of its own is not part of the message either.
        let mut call = case.call(1, &case.sealed.envelope, SINK);
        call["items"][0]["hosts"] = json!(["sink.example.com"]);
        let (status, answer) = case.two.a.post("/v1/exec", &call).await;
        assert_eq!(
            (status.as_u16(), answer["cause"].as_str()),
            (400, Some("shape"))
        );
        assert!(case.sink.requests().is_empty());
    }
}
