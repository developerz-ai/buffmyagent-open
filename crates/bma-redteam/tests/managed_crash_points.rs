//! Attack: the app is killed after each of the activation steps a to e (104/25 step 4), and the
//! sidecar crashes between the pointer's swap and the deletes (step d), then the app's reconcile
//! job runs (`bma_redteam::reconcile`: read the pointer, then promote, or abandon and discard).
//!
//! Expected, after every crash point: exactly one active version, its key object present, the
//! modelled database equal to the pointer with no pending row, every older envelope (and the
//! candidate the app lost) refused on both replicas, the active one opening on both, and after
//! the sweep exactly one key object left for the secret.
//!
//! The sidecar's crash is the fake key store failing (`fail_next`) on the first call after the
//! swap: the list that starts the deletes, or the first delete itself. `activate` makes no
//! `list` before the swap, so the first is exactly "after the swap, before any delete".

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_keysvc::KeyError;
use bma_keysvc::fake::Op;
use bma_managed::Sealed;
use bma_redteam::canary::canary;
use bma_redteam::key_store::{
    assert_pointer_names_a_live_key, data_key_name, data_keys, names_candidate, pointer,
};
use bma_redteam::managed_use::{bound_api, outcome, use_secret};
use bma_redteam::reconcile::{AppDb, Reconciled, Stored, activate, reconcile};
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::json;

mod managed_crash_points {
    use super::*;

    /// Where the run stops.
    #[derive(Clone, Copy, Debug)]
    enum Crash {
        /// After step a: sealed, never stored.
        AfterSeal,
        /// After step b: stored as pending, never activated.
        AfterStore,
        /// The sidecar dies after the swap, before its list of keys to delete.
        SidecarBeforeList,
        /// The sidecar dies after the swap, on its first delete.
        SidecarOnDelete,
        /// After steps c and d: activated, the answer never acted on.
        AfterActivate,
        /// After step e: promoted. Nothing is left to repair.
        AfterPromote,
    }

    /// Version `n` of the secret under test.
    fn at(n: u64) -> ManagedAddress {
        address(1, 7, n)
    }

    /// Version 1 sealed, stored, activated and promoted on replica A, as the app runs it.
    async fn first_version(two: &TwoReplicas, db: &mut AppDb) -> Sealed {
        let sealed = two.seal(&two.a, at(1), &plain(&canary(1), two.now())).await;
        db.store_pending(at(1), &sealed);
        let pending = db.row().unwrap().pending.clone().unwrap();
        assert_eq!(activate(&two.a, &pending).await, Ok(true));
        db.promote();
        sealed
    }

    /// Runs version 2's steps on replica A up to `crash`. The candidate, which the app may have
    /// lost.
    async fn second_version(two: &TwoReplicas, db: &mut AppDb, crash: Crash) -> Sealed {
        let sealed = two.seal(&two.a, at(2), &plain(&canary(2), two.now())).await;
        if matches!(crash, Crash::AfterSeal) {
            return sealed;
        }
        db.store_pending(at(2), &sealed);
        let pending = Stored {
            at: at(2),
            sealed: sealed.clone(),
        };
        match crash {
            Crash::AfterSeal | Crash::AfterStore => {}
            Crash::SidecarBeforeList | Crash::SidecarOnDelete => {
                let op = if matches!(crash, Crash::SidecarBeforeList) {
                    Op::List
                } else {
                    Op::Delete
                };
                two.a.keys.fail_next(op, KeyError::Unavailable);
                let died = activate(&two.a, &pending).await;
                assert_eq!(died, Err("X_SECRET_SOURCE_UNAVAILABLE".into()), "{crash:?}");
                two.a.keys.heal();
                // The swap landed and the old key is still there: the crash is real.
                let read = pointer(&two.b, at(2).org, at(2).secret).await;
                assert!(names_candidate(read.as_ref(), 2, &sealed.dk_id.to_hex()));
                assert_eq!(
                    data_keys(&two.b, at(1).org, at(1).secret).len(),
                    2,
                    "{crash:?}"
                );
            }
            Crash::AfterActivate | Crash::AfterPromote => {
                assert_eq!(activate(&two.a, &pending).await, Ok(true));
                if matches!(crash, Crash::AfterPromote) {
                    db.promote();
                }
            }
        }
        sealed
    }

    /// Every envelope the app ever had, the lost candidate included, opens only if the pointer
    /// names it, on both replicas.
    async fn only_the_active_one_opens(
        two: &TwoReplicas,
        db: &AppDb,
        lost: &Sealed,
        active: u64,
        base: u64,
    ) {
        let mut every: Vec<(ManagedAddress, Vec<u8>)> = db
            .ever()
            .iter()
            .map(|stored| (stored.at, stored.sealed.envelope.clone()))
            .collect();
        every.push((at(2), lost.envelope.clone()));
        for (k, (at, envelope)) in (0u64..).zip(every) {
            let value = canary(u32::try_from(at.version).unwrap());
            for (n, replica) in [(base + 2 * k, &two.a), (base + 2 * k + 1, &two.b)] {
                let used = use_secret(two, replica, n, at, &envelope, &value).await;
                if at.version == active {
                    assert_eq!(outcome(&used), Ok(()), "{}: {used}", replica.name);
                } else {
                    assert_eq!(outcome(&used), Err("X_SECRET_REVOKED".into()), "{used}");
                }
            }
        }
    }

    async fn crash_then_reconcile(crash: Crash) {
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let mut db = AppDb::default();
        first_version(&two, &mut db).await;
        let lost = second_version(&two, &mut db, crash).await;

        // The app restarts: its reconcile job runs, on the other replica.
        let repaired = reconcile(&mut db, &two.b).await;
        let expected = match crash {
            Crash::AfterSeal | Crash::AfterPromote => None,
            Crash::AfterStore => Some(Reconciled::Discarded),
            _ => Some(Reconciled::Promoted),
        };
        assert_eq!(repaired, expected, "{crash:?}");

        let read = pointer(&two.b, at(1).org, at(1).secret).await.unwrap();
        assert_eq!(read["state"], "active", "{crash:?}: {read}");
        let row = db.row().unwrap();
        assert!(row.pending.is_none(), "{crash:?}: a pending row is left");
        let current = row.current.clone().unwrap();
        assert!(
            names_candidate(
                Some(&read),
                current.at.version,
                &current.sealed.dk_id.to_hex()
            ),
            "{crash:?}: the database says {:?}, the pointer {read}",
            current.at
        );
        assert_pointer_names_a_live_key(&two.a, at(1).org, at(1).secret).await;
        let active_key = data_key_name(current.at, &current.sealed.dk_id.to_hex());
        if matches!(crash, Crash::SidecarBeforeList | Crash::SidecarOnDelete) {
            // The repeated activation repeated the deletes: no sweep needed.
            assert_eq!(
                data_keys(&two.a, at(1).org, at(1).secret),
                vec![active_key.clone()]
            );
        }
        only_the_active_one_opens(&two, &db, &lost, current.at.version, 100).await;

        // Past the candidate's life the sweep leaves the active key alone, and nothing else.
        two.world.clock.advance(601);
        two.a
            .outcome("/v1/vault/sweep", &json!({ "org": at(1).org }))
            .await
            .unwrap();
        assert_eq!(
            data_keys(&two.b, at(1).org, at(1).secret),
            vec![active_key],
            "{crash:?}"
        );
        only_the_active_one_opens(&two, &db, &lost, current.at.version, 200).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn killed_after_seal() {
        crash_then_reconcile(Crash::AfterSeal).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn killed_after_store() {
        crash_then_reconcile(Crash::AfterStore).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sidecar_killed_between_swap_and_the_list_of_deletes() {
        crash_then_reconcile(Crash::SidecarBeforeList).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sidecar_killed_on_the_first_delete() {
        crash_then_reconcile(Crash::SidecarOnDelete).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn killed_after_activate() {
        crash_then_reconcile(Crash::AfterActivate).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn killed_after_promote() {
        crash_then_reconcile(Crash::AfterPromote).await;
    }
}
