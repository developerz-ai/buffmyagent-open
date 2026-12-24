//! Attack: after each kind of reseal (re-entry of the value as a new version, a regate turning
//! signed gates on, one changing the set, one turning them off, an OAuth refresh sealed inside the
//! sidecar), the app sends the previous envelope to both replicas, each warm on it.
//!
//! Expected: refused every time (`X_SECRET_REVOKED`), the bound host receives nothing from the
//! old envelope, its key objects are gone; after a refresh no replica sends the old token again
//! (104/25 steps 4c-d, 7, 16, 18). Step 18's `carry` reseal adds one sealed field to a form.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_managed::Sealed;
use bma_redteam::canary::canary;
use bma_redteam::key_store::{data_key_name, data_keys, names};
use bma_redteam::managed_use::{bound_api, outcome, use_secret};
use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::{ManagedAddress, SignedGates};
use serde_json::{Value, json};

mod managed_reseal_destroys_old {
    use super::*;

    fn v(version: u64) -> ManagedAddress {
        address(1, 7, version)
    }

    /// Uses `sealed` at `at` on both replicas: both must answer `expect`.
    async fn on_both(
        two: &TwoReplicas,
        n: u64,
        at: ManagedAddress,
        sealed: &Sealed,
        expect: Result<(), &str>,
    ) {
        let value = canary(1);
        for (i, replica) in [&two.a, &two.b].into_iter().enumerate() {
            let used = use_secret(two, replica, n + i as u64, at, &sealed.envelope, &value).await;
            assert_eq!(
                outcome(&used),
                expect.map_err(str::to_owned),
                "{}: {used}",
                replica.name
            );
        }
    }

    /// A regate of `sealed` at `at` to `gates`, signed by `signer` when given, then activated.
    async fn regate(
        two: &TwoReplicas,
        at: ManagedAddress,
        sealed: &Sealed,
        gates: Option<SignedGates>,
        signer: Option<&Approver>,
    ) -> Sealed {
        let statement = gate_change(at, gates);
        let signature = signer.map_or(
            Value::Null,
            |s| json!({ "signer_spki": b64(&s.spki), "signature": b64(&s.sign(&statement)) }),
        );
        let body = json!({
            "org": at.org, "secret": at.secret, "version": at.version,
            "envelope": b64(&sealed.envelope), "statement": b64(&statement), "signature": signature,
        });
        let next = sealed_of(&two.a.outcome("/v1/vault/regate", &body).await.unwrap());
        let next_at = address(1, 7, at.version + 1);
        let won = two
            .b
            .outcome("/v1/vault/activate", &activate_body(next_at, &next))
            .await;
        assert_eq!(won.unwrap()["active"], true);
        next
    }

    /// After a reseal: the previous envelope refused on both replicas, the next one used on both,
    /// and only the next one's key object left.
    async fn check(
        two: &TwoReplicas,
        previous: (ManagedAddress, &Sealed),
        next: (ManagedAddress, &Sealed),
        n: u64,
    ) {
        on_both(two, n, previous.0, previous.1, Err("X_SECRET_REVOKED")).await;
        on_both(two, n + 2, next.0, next.1, Ok(())).await;
        let left = data_keys(&two.a, previous.0.org, previous.0.secret);
        assert_eq!(left, vec![data_key_name(next.0, &next.1.dk_id.to_hex())]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn re_entry_as_a_new_version() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let old = two
            .seal_active(&two.a, v(1), &plain(&canary(1), two.now()))
            .await;
        on_both(&two, 1, v(1), &old, Ok(())).await;
        let new = two
            .seal_active(&two.b, v(2), &plain(&canary(1), two.now()))
            .await;
        let sent = api.requests().len();
        check(&two, (v(1), &old), (v(2), &new), 10).await;
        assert_eq!(
            api.requests().len(),
            sent + 2,
            "only the new envelope's two calls were sent"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_kind_of_regate() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let approver = Approver::new(3);
        let second = Approver::new(4);
        let mut current = two
            .seal_active(&two.a, v(1), &plain(&canary(1), two.now()))
            .await;
        on_both(&two, 1, v(1), &current, Ok(())).await;
        // On (unsigned: the old set is null), changed (signed by the set), off (signed by the set).
        let steps: [(Option<SignedGates>, Option<&Approver>); 3] = [
            (Some(approver.gates(&["destroy_data"])), None),
            (Some(second.gates(&["destroy_data"])), Some(&approver)),
            (None, Some(&second)),
        ];
        for (version, (gates, signer)) in (1..).zip(steps) {
            let next = regate(&two, v(version), &current, gates, signer).await;
            let sent = api.requests().len();
            check(
                &two,
                (v(version), &current),
                (v(version + 1), &next),
                100 * version,
            )
            .await;
            assert_eq!(
                api.requests().len(),
                sent + 2,
                "the old envelope reached the host"
            );
            current = next;
        }
    }

    /// The form of the carried case: a key sent as a bearer, and a plain account field.
    fn keyed(value: &[u8], now: u64) -> bma_vault::managed::ManagedPlain {
        bma_redteam::forms::api_form(value, now)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_carried_field_reseal() {
        use bma_redteam::forms::{BEARER_RULE, TestField, activate, form, seal_active, seal_body};
        use bma_vault::managed::FieldType;
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let old = seal_active(&two, &two.a, v(1), &keyed(&canary(1), two.now())).await;
        let old = sealed_of(&old);
        on_both(&two, 1, v(1), &old, Ok(())).await;
        // The person raises the plain `account` field to secret: the entry holds only it.
        let raised = canary(3);
        let only: [TestField<'_>; 1] = [("account", "Account", FieldType::Text, Some(&raised))];
        let mut body = seal_body(&two, v(2), &form(&only, BEARER_RULE, two.now()), None, None);
        body["carry"] = json!({ "envelope": b64(&old.envelope) });
        let carried = two.a.outcome("/v1/vault/seal", &body).await.unwrap();
        activate(&two.b, v(2), &carried).await;
        let new = sealed_of(&carried);
        let sent = api.requests().len();
        check(&two, (v(1), &old), (v(2), &new), 10).await;
        assert_eq!(
            api.requests().len(),
            sent + 2,
            "only the carried envelope's two calls were sent"
        );
        // The key typed for version 1 is still the one sent: nothing but the field moved.
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        assert_eq!(
            api.requests().last().unwrap().header("authorization"),
            Some(bearer.as_str())
        );
    }

    const TOKENS: [&str; 4] = [
        "atok-quiver-marmot-0001",
        "rtok-lantern-otter-0001",
        "atok-ladder-heron-0002",
        "rtok-meadow-badger-0002",
    ];

    /// A token endpoint: the code grants set 1, set 1's refresh token grants set 2, once.
    fn provider(refreshes: Arc<AtomicUsize>) -> impl Fn(&Recorded) -> Vec<Vec<u8>> + Send + Sync {
        move |request: &Recorded| {
            let body = String::from_utf8_lossy(&request.body).into_owned();
            let set = |n: usize| {
                json!({
                    "access_token": TOKENS[2 * n], "token_type": "Bearer", "expires_in": 3600,
                    "refresh_token": TOKENS[2 * n + 1],
                })
            };
            let json = [("content-type", "application/json")];
            if body.contains("grant_type=authorization_code") {
                return reply(200, &json, set(0).to_string().as_bytes());
            }
            if refreshes.fetch_add(1, Ordering::SeqCst) == 0 && body.contains(TOKENS[1]) {
                return reply(200, &json, set(1).to_string().as_bytes());
            }
            reply(400, &json, br#"{"error":"invalid_grant"}"#)
        }
    }

    fn echo(request: &Recorded) -> Vec<Vec<u8>> {
        let seen = request.header("authorization").unwrap_or("none").to_owned();
        reply(
            200,
            &[("content-type", "application/json")],
            seen.as_bytes(),
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_oauth_refresh_sealed_inside_the_sidecar() {
        let two = TwoReplicas::new();
        let _auth = two
            .upstream(
                "auth.example.com",
                OTHER_IP,
                provider(Arc::new(AtomicUsize::new(0))),
            )
            .await;
        let mcp = two.upstream("mcp.example.com", BOUND_IP, echo).await;
        let at = address(1, 30, 1);
        let mut entered = plain(b"oauth-binding", two.now());
        entered.binding.hosts = vec!["auth.example.com".into(), "mcp.example.com".into()];
        entered.inject = Injection::OauthAccessToken;
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        let exchange = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "attempt": "attempt-0001",
            "token_endpoint": "https://auth.example.com/token", "resource": "https://mcp.example.com/mcp",
            "code": "code-otter-0001", "verifier": "verifier-0123456789-0123456789-0123456789-abc",
            "redirect_uri": "https://app.example.com/connectors/oauth/callback",
            "client_id": "https://app.example.com/oauth/client-metadata.json",
            "binding": { "reference": "bma://oauth-binding", "item": at.secret,
                         "items": [managed_item(at, &envelope)] },
        });
        let answer = two
            .a
            .outcome("/v1/oauth/exchange", &exchange)
            .await
            .unwrap();
        let secret_ref = answer["secret_ref"].as_str().unwrap().to_owned();
        let call = |n: u64| {
            let mut request =
                exec_request(n, two.now(), at.org, "POST", "https://mcp.example.com/mcp");
            request["actor"] = json!({
                "person": "0192f0c0-4444-7000-8000-000000000004", "agent": null, "client": null,
                "run": null, "token_kind": "api"
            });
            request["connection"]["kind"] = json!("mcp_http");
            request["connection"]["secret"] = json!({ "reference": secret_ref, "item": at.secret });
            request["items"] = json!([managed_item(at, &envelope)]);
            request["request"]["headers"] =
                json!([["authorization", format!("Bearer {secret_ref}")]]);
            with_body(
                request,
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            )
        };
        // Both replicas warm on the first set.
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            assert_eq!(replica.exec(&call(n)).await["status"], "ok");
        }
        let old_objects = names(&two.a, "oauth/");
        let refresh = json!({
            "v": 1, "org": at.org, "connection": CONNECTION, "secret_ref": secret_ref,
            "binding": { "reference": "bma://oauth-binding", "item": at.secret,
                         "items": [managed_item(at, &envelope)] },
        });
        two.b.outcome("/v1/oauth/refresh", &refresh).await.unwrap();
        for (n, replica) in [(3, &two.a), (4, &two.b)] {
            let result = replica.exec(&call(n)).await;
            assert_eq!(result["status"], "ok", "{}: {result}", replica.name);
            let sent = mcp.requests();
            let bearer = sent
                .last()
                .unwrap()
                .header("authorization")
                .unwrap()
                .to_owned();
            assert_eq!(
                bearer,
                format!("Bearer {}", TOKENS[2]),
                "{} sent the old set",
                replica.name
            );
        }
        // One token set object and its key, plus the binding's: the old set's key is gone.
        assert_eq!(names(&two.a, "oauth/").len(), old_objects.len());
        assert_eq!(names(&two.a, "dk/").len(), 2, "{:?}", names(&two.a, "dk/"));
    }
}
