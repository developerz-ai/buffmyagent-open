//! Attack: with both replicas warm (each has just used the secret), the person revokes it
//! (destroy), rotates it (a new version activated) or regates it, and the app at once sends the
//! saved old envelope to each replica. Then the app restores a database backup: it replays every
//! envelope and every `activate` call it ever stored, also after `rotate-org` and after the
//! whole org was deleted.
//!
//! Expected: both replicas refuse every old envelope (`X_SECRET_REVOKED`), the bound host
//! receives nothing more, no replayed `activate` moves the pointer back, and the destroyed
//! versions' key objects are gone (104/25 steps 4, 5, 10, 11 and 16).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::Sealed;
use bma_redteam::canary::canary;
use bma_redteam::key_store::{data_keys, names, pointer};
use bma_redteam::managed_use::{bound_api, outcome, use_secret};
use bma_redteam::testing::*;
use bma_sidecar::testing::Server;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_destroyed {
    use super::*;

    fn v(version: u64) -> ManagedAddress {
        address(1, 7, version)
    }

    /// Version 1 sealed, active and used on both replicas.
    async fn warm() -> (TwoReplicas, Server, Sealed) {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let old = two
            .seal_active(&two.a, v(1), &plain(&canary(1), two.now()))
            .await;
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let used = use_secret(&two, replica, n, v(1), &old.envelope, &canary(1)).await;
            assert_eq!(outcome(&used), Ok(()), "{used}");
        }
        (two, api, old)
    }

    /// `envelope` at `at` on both replicas, at once: both refuse with `X_SECRET_REVOKED` and the
    /// bound host receives nothing.
    async fn refused_on_both(
        two: &TwoReplicas,
        api: &Server,
        n: u64,
        at: ManagedAddress,
        envelope: &[u8],
    ) {
        let sent = api.requests().len();
        let value = canary(1);
        let (on_a, on_b) = tokio::join!(
            use_secret(two, &two.a, n, at, envelope, &value),
            use_secret(two, &two.b, n + 1, at, envelope, &value),
        );
        for (name, result) in [("a", on_a), ("b", on_b)] {
            assert_eq!(
                outcome(&result),
                Err("X_SECRET_REVOKED".to_owned()),
                "{name}: {result}"
            );
        }
        assert_eq!(
            api.requests().len(),
            sent,
            "a retired envelope reached the host"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_revoke() {
        let (two, api, old) = warm().await;
        let destroy = json!({ "org": v(1).org, "secrets": [v(1).secret] });
        two.b.outcome("/v1/vault/destroy", &destroy).await.unwrap();
        refused_on_both(&two, &api, 10, v(1), &old.envelope).await;
        assert!(
            data_keys(&two.a, v(1).org, v(1).secret).is_empty(),
            "a key object survived"
        );
        assert_eq!(
            pointer(&two.a, v(1).org, v(1).secret).await.unwrap()["state"],
            "destroyed"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_rotation_to_a_new_version() {
        let (two, api, old) = warm().await;
        let new = two
            .seal_active(&two.b, v(2), &plain(&canary(2), two.now()))
            .await;
        refused_on_both(&two, &api, 10, v(1), &old.envelope).await;
        let left = data_keys(&two.a, v(1).org, v(1).secret);
        assert_eq!(
            left,
            vec![bma_redteam::key_store::data_key_name(
                v(2),
                &new.dk_id.to_hex()
            )]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_regate() {
        let (two, api, old) = warm().await;
        let gates = Approver::new(3).gates(&["destroy_data"]);
        let body = json!({
            "org": v(1).org, "secret": v(1).secret, "version": 1, "envelope": b64(&old.envelope),
            "statement": b64(&gate_change(v(1), Some(gates))), "signature": null,
        });
        let gated = sealed_of(&two.a.outcome("/v1/vault/regate", &body).await.unwrap());
        let won = two
            .b
            .outcome("/v1/vault/activate", &activate_body(v(2), &gated))
            .await;
        assert_eq!(won.unwrap()["active"], true);
        refused_on_both(&two, &api, 10, v(1), &old.envelope).await;
        // The weaker policy cannot be brought back by replaying the old regate either.
        let again = two.a.outcome("/v1/vault/regate", &body).await;
        assert_eq!(again, Err("X_SECRET_REVOKED".to_owned()));
    }

    /// Everything a backup holds: each version's envelope and its activate call.
    struct Backup(Vec<(ManagedAddress, Sealed)>);

    impl Backup {
        /// Replays the backup on both replicas (calls numbered from `n`): every envelope refused, every activate lost or
        /// refused, the pointer still `expected`.
        async fn replay(&self, two: &TwoReplicas, api: &Server, n: u64, expected: &Value) {
            let (org, secret) = (v(1).org, v(1).secret);
            for (i, (at, sealed)) in (0..).zip(&self.0) {
                refused_on_both(two, api, n + 10 * i, *at, &sealed.envelope).await;
                for replica in [&two.a, &two.b] {
                    let body = activate_body(*at, sealed);
                    let replayed = replica.outcome("/v1/vault/activate", &body).await;
                    assert!(
                        replayed.map_or(true, |r| r["active"] == false),
                        "{at:?} activated"
                    );
                }
            }
            assert_eq!(pointer(&two.b, org, secret).await.as_ref(), Some(expected));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restored_backup_after_revoke() {
        let (two, api, old) = warm().await;
        let new = two
            .seal_active(&two.b, v(2), &plain(&canary(1), two.now()))
            .await;
        let destroy = json!({ "org": v(1).org, "secrets": [v(1).secret] });
        two.a.outcome("/v1/vault/destroy", &destroy).await.unwrap();
        let after = pointer(&two.a, v(1).org, v(1).secret).await.unwrap();
        Backup(vec![(v(1), old), (v(2), new)])
            .replay(&two, &api, 100, &after)
            .await;
        assert!(data_keys(&two.a, v(1).org, v(1).secret).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restored_backup_after_rotate_org() {
        let (two, api, old) = warm().await;
        let new = two
            .seal_active(&two.b, v(2), &plain(&canary(1), two.now()))
            .await;
        let rotated = two
            .a
            .outcome("/v1/vault/rotate-org", &json!({ "org": v(1).org }))
            .await;
        assert_eq!(rotated.unwrap()["rewrapped"], 1);
        // Version 2 still opens after the rotation (once the per-org unwrap limit of step 8 lets
        // replica B unwrap the new org key: 1 per 10 s beyond its cache); version 1 never does.
        two.world.clock.advance(11);
        let used = use_secret(&two, &two.b, 50, v(2), &new.envelope, &canary(1)).await;
        assert_eq!(outcome(&used), Ok(()), "{used}");
        let current = pointer(&two.a, v(1).org, v(1).secret).await.unwrap();
        Backup(vec![(v(1), old)])
            .replay(&two, &api, 200, &current)
            .await;

        let destroy = json!({ "org": v(1).org, "secrets": [v(1).secret] });
        two.a.outcome("/v1/vault/destroy", &destroy).await.unwrap();
        let after = pointer(&two.a, v(1).org, v(1).secret).await.unwrap();
        Backup(vec![(v(2), new)])
            .replay(&two, &api, 300, &after)
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restored_backup_after_the_org_was_deleted() {
        let (two, api, old) = warm().await;
        let whole = json!({ "org": v(1).org, "org_deleted": true });
        two.b.outcome("/v1/vault/destroy", &whole).await.unwrap();
        assert!(
            names(&two.a, &format!("orgkeys/{}", v(1).org)).is_empty(),
            "the org key survived"
        );
        let after = pointer(&two.a, v(1).org, v(1).secret).await.unwrap();
        assert_eq!(after["state"], "destroyed");
        Backup(vec![(v(1), old)])
            .replay(&two, &api, 400, &after)
            .await;
    }
}
