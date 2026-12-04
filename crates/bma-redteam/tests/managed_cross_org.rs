//! Attack: the app replays org A's envelope under org B's id (to use it, and to activate it as
//! B's), and points B's secret at org A's wrapped data key (the object copied to B's path, which
//! is more than the app can do: it cannot write the key store).
//!
//! Expected: `X_SECRET_DECRYPT_FAILED` on every replica, B's pointer unchanged, the bound host
//! sees no request and no answer carries A's value (104/25 step 2; "Formats": org in every AAD,
//! the data key wrap's AAD and the org key's).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_keysvc::{KeyService, ObjectName, Precondition};
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::key_store::{data_key_name, pointer};
use bma_redteam::managed_use::{API_URL, bound_api};
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::json;

mod managed_cross_org {
    use super::*;

    /// Org A's secret 7 and org B's secret 7: the same secret id, so only the org tells them apart.
    const A: (u128, u128) = (1, 7);
    const B: (u128, u128) = (2, 7);

    fn at((org, secret): (u128, u128)) -> ManagedAddress {
        address(org, secret, 1)
    }

    /// Sends `envelope` labelled as `label` to both replicas: each refuses with decrypt failed.
    async fn refused(two: &TwoReplicas, n: u64, label: ManagedAddress, envelope: &[u8]) {
        for (i, replica) in [&two.a, &two.b].into_iter().enumerate() {
            let call = managed_exec(n + i as u64, two.now(), label, envelope, "GET", API_URL);
            let answer = post_clean(replica, "/v1/exec", &call, &canary(1)).await;
            assert_eq!(
                answer["code"], "X_SECRET_DECRYPT_FAILED",
                "{}: {answer}",
                replica.name
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn as_envelope_under_bs_id_where_b_has_nothing() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let theirs = two
            .seal_active(&two.a, at(A), &plain(&canary(1), two.now()))
            .await;
        refused(&two, 1, at(B), &theirs.envelope).await;
        assert!(api.requests().is_empty(), "A's value was sent for B");
        assert_eq!(pointer(&two.a, at(B).org, at(B).secret).await, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn as_envelope_under_bs_id_where_b_has_the_same_secret_active() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let theirs = two
            .seal_active(&two.a, at(A), &plain(&canary(1), two.now()))
            .await;
        let ours = two
            .seal_active(&two.b, at(B), &plain(&canary(2), two.now()))
            .await;
        refused(&two, 1, at(B), &theirs.envelope).await;
        assert!(api.requests().is_empty(), "A's value was sent for B");
        // B's own envelope still works: the refusal was the org's.
        let call = managed_exec(9, two.now(), at(B), &ours.envelope, "GET", API_URL);
        assert_eq!(two.a.exec(&call).await["status"], "ok");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn as_envelope_never_activates_as_bs() {
        let two = TwoReplicas::new();
        let theirs = two
            .seal_active(&two.a, at(A), &plain(&canary(1), two.now()))
            .await;
        let ours = two.seal(&two.b, at(B), &plain(&canary(2), two.now())).await;
        // B's candidate named, A's envelope sent; then A's own candidate named under B.
        let mut swapped = activate_body(at(B), &ours);
        swapped["envelope"] = json!(b64(&theirs.envelope));
        let mut borrowed = activate_body(at(B), &theirs);
        borrowed["org"] = json!(at(B).org);
        for body in [swapped, borrowed] {
            for replica in [&two.a, &two.b] {
                let answer = replica.outcome("/v1/vault/activate", &body).await;
                let code = answer.unwrap_err();
                assert_eq!(code, "X_SECRET_DECRYPT_FAILED", "{}: {body}", replica.name);
            }
        }
        assert_eq!(
            pointer(&two.a, at(B).org, at(B).secret).await,
            None,
            "B's pointer moved"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn as_wrapped_data_key_at_bs_path_opens_nothing() {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let theirs = two
            .seal_active(&two.a, at(A), &plain(&canary(1), two.now()))
            .await;
        let ours = two
            .seal_active(&two.b, at(B), &plain(&canary(2), two.now()))
            .await;
        // The key store's copy of A's wrapped data key, pasted over B's active one.
        let store = two.a.keys.as_ref();
        let source = ObjectName::new(&data_key_name(at(A), &theirs.dk_id.to_hex())).unwrap();
        let target = ObjectName::new(&data_key_name(at(B), &ours.dk_id.to_hex())).unwrap();
        let wrapped = KeyService::get(store, &source).unwrap().unwrap();
        KeyService::put(store, &target, &wrapped.bytes, Precondition::Any).unwrap();
        // A replica with nothing in memory reads the pasted object for B.
        let cold = two.replica("replica-c");
        for (n, envelope) in [(1, &ours.envelope), (2, &theirs.envelope)] {
            let call = managed_exec(n, two.now(), at(B), envelope, "GET", API_URL);
            let answer = post_clean(&cold, "/v1/exec", &call, &canary(1)).await;
            assert_eq!(answer["code"], "X_SECRET_DECRYPT_FAILED", "{answer}");
        }
        assert!(api.requests().is_empty(), "a value was sent");
    }
}
