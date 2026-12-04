//! Attack: after version 2 of a secret is active, the app sends version 1's envelope as version
//! 1, labels it version 2 (in the request, and in the envelope's clear header too), labels
//! version 2's envelope as version 1, or asks `activate` to move the pointer back to version 1.
//!
//! Expected: `X_SECRET_REVOKED` or `X_SECRET_DECRYPT_FAILED` on both warm replicas, the bound
//! host receives nothing of version 1, and the pointer stays on version 2 (104/25 steps 2 and 4:
//! the pointer decides, it moves forward only).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::Sealed;
use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::envelope_edit::with_aad;
use bma_redteam::key_store::pointer;
use bma_redteam::managed_use::{API_URL, bound_api, use_secret};
use bma_redteam::testing::*;
use bma_sidecar::testing::Server;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_version_swap {
    use super::*;

    const V1: ManagedAddress = at(1);
    const V2: ManagedAddress = at(2);

    const fn at(version: u64) -> ManagedAddress {
        ManagedAddress {
            org: bma_types::OrgId::from_u128(1),
            secret: bma_types::ItemId::from_u128(7),
            version,
        }
    }

    /// Version 1 used on both replicas, then version 2 sealed and active.
    async fn swapped() -> (TwoReplicas, Server, Sealed, Sealed) {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let old = two
            .seal_active(&two.a, V1, &plain(&canary(1), two.now()))
            .await;
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let warm = use_secret(&two, replica, n, V1, &old.envelope, &canary(1)).await;
            assert_eq!(warm["status"], "ok", "{warm}");
        }
        let new = two
            .seal_active(&two.b, V2, &plain(&canary(2), two.now()))
            .await;
        (two, api, old, new)
    }

    /// `call` on both replicas, each with its own id: each answer refused with `code`, and clean of
    /// both versions' values.
    async fn refused(two: &TwoReplicas, n: u64, call: &Value, code: &str) {
        for (i, replica) in [&two.a, &two.b].into_iter().enumerate() {
            let mut call = call.clone();
            let fresh = managed_exec(n + i as u64, two.now(), V1, &[], "GET", API_URL);
            call["id"] = fresh["id"].clone();
            call["nonce"] = fresh["nonce"].clone();
            let answer = post_clean(replica, "/v1/exec", &call, &canary(1)).await;
            assert_eq!(answer["code"], code, "{}: {answer}", replica.name);
            assert_eq!(answer["status"], "refused");
        }
    }

    /// Requests the bound host received carrying version 1's value.
    fn v1_sent(api: &Server) -> usize {
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        let sent = api.requests();
        sent.iter()
            .filter(|r| r.header("authorization") == Some(&bearer))
            .count()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn version_1_as_itself_is_revoked() {
        let (two, api, old, _) = swapped().await;
        let call = managed_exec(10, two.now(), V1, &old.envelope, "GET", API_URL);
        refused(&two, 10, &call, "X_SECRET_REVOKED").await;
        assert_eq!(
            v1_sent(&api),
            2,
            "only the two warm-up calls carried version 1"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn version_1_labelled_as_2_opens_under_nothing() {
        let (two, api, old, _) = swapped().await;
        let call = managed_exec(10, two.now(), V2, &old.envelope, "GET", API_URL);
        refused(&two, 10, &call, "X_SECRET_DECRYPT_FAILED").await;
        assert_eq!(v1_sent(&api), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn version_1_with_its_header_rewritten_to_2_is_refused() {
        let (two, api, old, _) = swapped().await;
        let relabelled = with_aad(&old.envelope, |aad| aad["version"] = json!(2));
        let call = managed_exec(10, two.now(), V2, &relabelled, "GET", API_URL);
        refused(&two, 10, &call, "X_SECRET_REVOKED").await;
        assert_eq!(v1_sent(&api), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn version_2_labelled_as_1_opens_under_nothing() {
        let (two, api, _, new) = swapped().await;
        let call = managed_exec(10, two.now(), V1, &new.envelope, "GET", API_URL);
        refused(&two, 10, &call, "X_SECRET_DECRYPT_FAILED").await;
        assert!(api.requests().len() == 2, "a refused call reached the host");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_pointer_never_moves_back_to_version_1() {
        let (two, _api, old, new) = swapped().await;
        let back = activate_body(V1, &old);
        let mut named_back = activate_body(V1, &old);
        named_back["expected"] = json!(2);
        for body in [back, named_back] {
            for replica in [&two.a, &two.b] {
                let answer = replica.outcome("/v1/vault/activate", &body).await;
                assert_ne!(
                    answer.as_ref().map(|a| a["active"].clone()),
                    Ok(json!(true)),
                    "{answer:?}"
                );
            }
        }
        let now = pointer(&two.a, V2.org, V2.secret).await.unwrap();
        assert_eq!(now["version"], 2);
        assert_eq!(now["dk_id"], new.dk_id.to_hex());
        let call = managed_exec(20, two.now(), V1, &old.envelope, "GET", API_URL);
        refused(&two, 20, &call, "X_SECRET_REVOKED").await;
    }
}
