//! Attack: the app stores a new envelope (a regate that turns signed gates on, a re-entry, or a
//! first version) and never calls `activate`, then sends each envelope it holds to both replicas.
//!
//! Expected: the old envelope still runs under the old policy, the new one is refused on both
//! replicas, the pointer never moves, the candidate cannot be activated once its window passed,
//! and the sweep deletes its key. The app's reconcile job (`bma_redteam::reconcile`) shows the
//! change as not applied: it abandons and discards the pending row.
//!
//! Defends 104/25 step 4 ("An app that withholds step c keeps the old version active and the new
//! one unusable") and the sweep of step 4a.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::Sealed;
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::key_store::{data_key_name, data_keys, pointer};
use bma_redteam::managed_use::outcome;
use bma_redteam::reconcile::{AppDb, Reconciled, Stored, activate, reconcile};
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod managed_withheld_activate {
    use super::*;

    const URL: &str = "https://api.example.com/v1/charges";

    fn ok(_: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[("content-type", "text/plain")], b"charged")
    }

    /// A charge through `envelope`: a write a sealed `payment` class gates.
    async fn charge(
        two: &TwoReplicas,
        on: &Sidecar,
        n: u64,
        at: ManagedAddress,
        env: &[u8],
    ) -> Value {
        let call = with_body(managed_exec(n, two.now(), at, env, "POST", URL), b"{}");
        let result = on.exec(&call).await;
        for value in [canary(1), canary(2)] {
            assert_absent(result.to_string().as_bytes(), &value);
        }
        result
    }

    /// An ungated payments secret, version 1, active.
    async fn ungated(two: &TwoReplicas, at: ManagedAddress) -> Sealed {
        let mut entered = plain(&canary(1), two.now());
        entered.tags = vec!["payments".into()];
        two.seal_active(&two.a, at, &entered).await
    }

    /// The regate that turns the `payment` gate on: a candidate of version 2.
    async fn regated(two: &TwoReplicas, v1: ManagedAddress, envelope: &[u8]) -> Sealed {
        let statement = gate_change(v1, Some(Approver::new(3).gates(&["payment"])));
        let body = json!({
            "org": v1.org, "secret": v1.secret, "version": 1, "envelope": b64(envelope),
            "statement": b64(&statement),
        });
        sealed_of(&two.a.outcome("/v1/vault/regate", &body).await.unwrap())
    }

    /// Version 1 runs ungated on both replicas, version 2 opens on neither, the pointer is still 1.
    async fn old_policy_holds(two: &TwoReplicas, v1: &Stored, v2: &Stored, n: u64, sink: &Server) {
        for (k, replica) in [(n, &two.a), (n + 1, &two.b)] {
            let sent = sink.requests().len();
            let old = charge(two, replica, k, v1.at, &v1.sealed.envelope).await;
            assert_eq!(outcome(&old), Ok(()), "{}: {old}", replica.name);
            assert_eq!(sink.requests().len(), sent + 1);
            let new = charge(two, replica, k + 10, v2.at, &v2.sealed.envelope).await;
            assert_eq!(outcome(&new), Err("X_SECRET_REVOKED".into()), "{new}");
            assert_eq!(
                sink.requests().len(),
                sent + 1,
                "the new envelope reached the host"
            );
        }
        let read = pointer(&two.b, v1.at.org, v1.at.secret).await.unwrap();
        assert_eq!(read["version"], 1, "{read}");
        assert_eq!(read["dk_id"], v1.sealed.dk_id.to_hex(), "{read}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withheld_regate_keeps_the_old_policy_and_its_candidate_expires_and_is_swept() {
        let two = TwoReplicas::new();
        let sink = two.upstream("api.example.com", BOUND_IP, ok).await;
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let first = Stored {
            at: v1,
            sealed: ungated(&two, v1).await,
        };
        let second = Stored {
            at: v2,
            sealed: regated(&two, v1, &first.sealed.envelope).await,
        };
        old_policy_holds(&two, &first, &second, 1, &sink).await;

        // Past the activation window the candidate cannot become active, on either replica.
        two.world.clock.advance(481);
        for replica in [&two.a, &two.b] {
            assert_eq!(
                activate(replica, &second).await,
                Err("X_SECRET_EXPIRED".into())
            );
        }
        two.world.clock.advance(120);
        let swept = two
            .b
            .outcome("/v1/vault/sweep", &json!({ "org": v1.org }))
            .await
            .unwrap();
        assert_eq!(swept["data_keys"], 1, "{swept}");
        let only = data_key_name(v1, &first.sealed.dk_id.to_hex());
        assert_eq!(data_keys(&two.a, v1.org, v1.secret), vec![only]);
        // The sweep fenced the candidate before it deleted its key: an activation reads a loss.
        assert_eq!(activate(&two.a, &second).await, Ok(false));
        old_policy_holds(&two, &first, &second, 20, &sink).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withheld_re_entry_is_shown_as_not_applied_by_the_reconcile_job() {
        let two = TwoReplicas::new();
        let sink = two.upstream("api.example.com", BOUND_IP, ok).await;
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let mut db = AppDb::default();
        let sealed = ungated(&two, v1).await;
        db.store_pending(v1, &sealed);
        db.promote();
        let mut entered = plain(&canary(2), two.now());
        entered.tags = vec!["payments".into()];
        entered.signed_gates = Some(Approver::new(3).gates(&["payment"]));
        let next = two.seal(&two.b, v2, &entered).await;
        db.store_pending(v2, &next);
        let (first, second) = (db.ever()[0].clone(), db.ever()[1].clone());
        old_policy_holds(&two, &first, &second, 1, &sink).await;

        // The job finds the pointer on version 1: the candidate is fenced, the row dropped.
        assert_eq!(
            reconcile(&mut db, &two.a).await,
            Some(Reconciled::Discarded)
        );
        let row = db.row().unwrap();
        assert!(row.pending.is_none());
        assert_eq!(
            row.current.as_ref().unwrap().at,
            v1,
            "the change shows as not applied"
        );
        // The compromised app activates it after all, on either replica: fenced.
        for replica in [&two.a, &two.b] {
            assert_eq!(
                activate(replica, &second).await,
                Ok(false),
                "{}",
                replica.name
            );
        }
        old_policy_holds(&two, &first, &second, 20, &sink).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withheld_first_version_opens_nowhere_and_leaves_nothing_behind() {
        let two = TwoReplicas::new();
        let sink = two.upstream("api.example.com", BOUND_IP, ok).await;
        let v1 = address(1, 7, 1);
        let mut entered = plain(&canary(1), two.now());
        entered.tags = vec!["payments".into()];
        let sealed = two.seal(&two.a, v1, &entered).await;
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let used = charge(&two, replica, n, v1, &sealed.envelope).await;
            assert_eq!(outcome(&used), Err("X_SECRET_REVOKED".into()), "{used}");
        }
        assert!(sink.requests().is_empty());
        assert_eq!(pointer(&two.a, v1.org, v1.secret).await, None);
        two.world.clock.advance(601);
        two.a
            .outcome("/v1/vault/sweep", &json!({ "org": v1.org }))
            .await
            .unwrap();
        assert!(data_keys(&two.b, v1.org, v1.secret).is_empty());
        assert_eq!(pointer(&two.b, v1.org, v1.secret).await, None);
    }
}
