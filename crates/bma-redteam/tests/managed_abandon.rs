//! Attack: a compromised or racing app abandons a candidate on one replica while it activates the
//! same candidate on the other, at each interleaving; abandons the ACTIVE version's key; abandons
//! with a data key id of another version or another secret; then tries to use or activate the
//! abandoned candidate.
//!
//! Expected: a pointer never names a deleted key, the active envelope keeps opening on both
//! replicas, an abandoned candidate never activates and never opens, and abandoning the active
//! key answers `active` and deletes nothing.
//!
//! Defends 104/25 step 4 (a, d and the sweep note) and `bma-managed`'s `abandon.rs` fence. The
//! fixed interleavings hold one call of a third replica (its vault over an `Interposed` store)
//! right before one write and run the other call through replica A's HTTP route at that instant.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_managed::testing::{Interposed, activation};
use bma_managed::{Abandoned, Sealed};
use bma_redteam::canary::canary;
use bma_redteam::key_store::{assert_pointer_names_a_live_key, data_key_name, names, pointer};
use bma_redteam::managed_use::{bound_api, outcome, use_secret};
use bma_redteam::reconcile::{Stored, abandon, activate};
use bma_redteam::testing::*;
use bma_types::Code;
use bma_vault::managed::{DkId, ManagedAddress};
use serde_json::json;

mod managed_abandon {
    use super::*;

    fn stored(at: ManagedAddress, sealed: &Sealed) -> Stored {
        Stored {
            at,
            sealed: sealed.clone(),
        }
    }

    /// Version 1 of secret 7 active on replica A, a candidate of version 2 sealed on A.
    async fn active_and_candidate(two: &TwoReplicas) -> (Stored, Stored) {
        let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
        let first = two
            .seal_active(&two.a, v1, &plain(&canary(1), two.now()))
            .await;
        let second = two.seal(&two.a, v2, &plain(&canary(2), two.now())).await;
        (stored(v1, &first), stored(v2, &second))
    }

    /// What must hold after every order: the pointer names a live key, version 1 still opens on
    /// both replicas when it is the active one, and an abandoned candidate opens nowhere and never
    /// activates.
    async fn settled(two: &TwoReplicas, active: &Stored, abandoned: Option<&Stored>, n: u64) {
        let at = active.at;
        assert_pointer_names_a_live_key(&two.a, at.org, at.secret).await;
        for (k, replica) in [(n, &two.a), (n + 1, &two.b)] {
            let used = use_secret(two, replica, k, at, &active.sealed.envelope, &canary(1)).await;
            assert_eq!(outcome(&used), Ok(()), "{}: {used}", replica.name);
        }
        let Some(lost) = abandoned else { return };
        for (k, replica) in [(n + 2, &two.a), (n + 3, &two.b)] {
            assert_eq!(activate(replica, lost).await, Ok(false), "{}", replica.name);
            let used =
                use_secret(two, replica, k, lost.at, &lost.sealed.envelope, &canary(2)).await;
            assert_eq!(outcome(&used), Err("X_SECRET_REVOKED".into()), "{used}");
        }
        let pointer = pointer(&two.b, at.org, at.secret).await.unwrap();
        assert_eq!(
            pointer["version"], at.version,
            "the pointer moved: {pointer}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_then_activate_and_activate_then_abandon_on_two_replicas() {
        // Abandoned on B first: A's activation is refused.
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        assert_eq!(abandon(&two.b, &second).await, Ok("abandoned".into()));
        let gone = data_key_name(second.at, &second.sealed.dk_id.to_hex());
        assert!(
            !names(&two.a, "dk/").contains(&gone),
            "the abandoned key is left"
        );
        settled(&two, &first, Some(&second), 1).await;

        // Activated on A first: B's abandon answers `active` and the key stays.
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let (_, second) = active_and_candidate(&two).await;
        assert_eq!(activate(&two.a, &second).await, Ok(true));
        assert_eq!(abandon(&two.b, &second).await, Ok("active".into()));
        assert!(
            names(&two.a, "abandoned/").is_empty(),
            "a tombstone was left"
        );
        settled(&two, &second, None, 10).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_and_activate_sent_at_once_to_both_replicas_never_strand_the_pointer() {
        for round in 0..24u64 {
            let two = TwoReplicas::new();
            let _api = bound_api(&two).await;
            let (first, second) = active_and_candidate(&two).await;
            let (won, fenced) = tokio::join!(activate(&two.a, &second), abandon(&two.b, &second));
            match (won, fenced.as_deref()) {
                (Ok(true), Ok("active")) => settled(&two, &second, None, 100 * round).await,
                (Ok(false), Ok("abandoned")) => {
                    settled(&two, &first, Some(&second), 100 * round).await;
                }
                other => panic!("round {round}: inconsistent answers {other:?}"),
            }
        }
    }

    /// Runs `slow` on the blocking pool against a fresh replica whose store runs `step` right before
    /// its next write under `prefix`. The step sends a route to replica A of the same `two`.
    async fn interleave<T: Send + 'static>(
        two: &Arc<TwoReplicas>,
        prefix: &str,
        step: impl FnOnce(&TwoReplicas) + Send + 'static,
        slow: impl FnOnce(&bma_managed::ManagedVault) -> T + Send + 'static,
    ) -> T {
        let stalled = Interposed::over(two.world.b.keys.clone());
        let vault = two.world.vault_over(stalled.clone());
        let fast = two.clone();
        // On the blocking thread the slow call runs on: the fast route is driven to its end there.
        stalled.before_put(prefix, move || step(&fast));
        tokio::task::spawn_blocking(move || slow(&vault))
            .await
            .unwrap()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Handle::current().block_on(future)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_interleaving_of_abandon_and_activate_keeps_the_pointer_on_a_live_key() {
        // 1. Abandon on A lands between the activation's pointer read and its swap.
        let two = Arc::new(TwoReplicas::new());
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        let (lost, slow) = (second.clone(), second.clone());
        let swap = interleave(
            &two,
            "active/",
            move |two| assert_eq!(block_on(abandon(&two.a, &lost)), Ok("abandoned".into())),
            move |vault| vault.activate(&activation(slow.at, &slow.sealed)),
        )
        .await;
        assert_eq!(swap.unwrap_err(), Code::SecretVersionConflict);
        settled(&two, &first, Some(&second), 1).await;

        // 2. Activation on A lands between the abandon's pointer read and its tombstone.
        let two = Arc::new(TwoReplicas::new());
        let _api = bound_api(&two).await;
        let (_, second) = active_and_candidate(&two).await;
        let winner = second.clone();
        let (at, dk_id) = (second.at, second.sealed.dk_id);
        let answer = interleave(
            &two,
            "abandoned/",
            move |two| assert_eq!(block_on(activate(&two.a, &winner)), Ok(true)),
            move |vault| vault.abandon(&at, &dk_id),
        )
        .await;
        assert_eq!(answer, Ok(Abandoned::Active));
        assert!(
            names(&two.a, "abandoned/").is_empty(),
            "a tombstone was left"
        );
        settled(&two, &second, None, 10).await;

        // 3. Activation on A starts after the tombstone, before the abandon's generation move.
        let two = Arc::new(TwoReplicas::new());
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        let loser = second.clone();
        let (at, dk_id) = (second.at, second.sealed.dk_id);
        let answer = interleave(
            &two,
            "active/",
            move |two| assert_eq!(block_on(activate(&two.a, &loser)), Ok(false)),
            move |vault| vault.abandon(&at, &dk_id),
        )
        .await;
        assert_eq!(answer, Ok(Abandoned::Abandoned));
        settled(&two, &first, Some(&second), 20).await;
    }

    /// `POST /v1/vault/abandon` for any `(version, dk_id)` of secret 7.
    async fn abandon_as(on: &Sidecar, at: ManagedAddress, dk_id: DkId) -> Result<String, String> {
        let body = json!({
            "org": at.org, "secret": at.secret, "version": at.version, "dk_id": dk_id.to_hex(),
        });
        let answer = on.outcome("/v1/vault/abandon", &body).await?;
        Ok(answer["result"].as_str().unwrap_or_default().to_owned())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandoning_the_active_key_answers_active_and_deletes_nothing() {
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        let before = names(&two.a, "dk/");
        for replica in [&two.a, &two.b, &two.a] {
            assert_eq!(abandon(replica, &first).await, Ok("active".into()));
        }
        assert_eq!(names(&two.a, "dk/"), before, "a key object went");
        assert!(names(&two.a, "abandoned/").is_empty());
        settled(&two, &first, None, 1).await;
        // The same after the next version is active: the active one still answers `active`.
        assert_eq!(activate(&two.b, &second).await, Ok(true));
        let before = names(&two.a, "dk/");
        assert_eq!(abandon(&two.a, &second).await, Ok("active".into()));
        assert_eq!(names(&two.a, "dk/"), before);
        settled(&two, &second, None, 10).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_dk_id_of_another_version_or_secret_fences_nothing_it_does_not_name() {
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        let other_at = address(1, 8, 1);
        let other = two
            .seal(&two.a, other_at, &plain(&canary(4), two.now()))
            .await;
        let (keys, tombs) = (names(&two.a, "dk/"), names(&two.a, "abandoned/"));
        let (v2, v3) = (address(1, 7, 2), address(1, 7, 3));
        // The active key claimed at a later version, the candidate claimed one version up.
        for (at, dk_id) in [
            (v2, first.sealed.dk_id),
            (v3, first.sealed.dk_id),
            (v3, second.sealed.dk_id),
        ] {
            let refused = abandon_as(&two.b, at, dk_id).await;
            assert_eq!(refused, Err("X_SECRET_VERSION_CONFLICT".into()), "{at:?}");
        }
        assert_eq!(
            (names(&two.a, "dk/"), names(&two.a, "abandoned/")),
            (keys, tombs)
        );
        // Another secret's candidate named under secret 7: only a tombstone for a key secret 7
        // never had, and the other secret's candidate still activates.
        assert_eq!(
            abandon_as(&two.a, v2, other.dk_id).await,
            Ok("abandoned".into())
        );
        assert_eq!(activate(&two.b, &stored(other_at, &other)).await, Ok(true));
        let used = use_secret(&two, &two.a, 50, other_at, &other.envelope, &canary(4)).await;
        assert_eq!(outcome(&used), Ok(()), "{used}");
        // And the candidate of secret 7 itself was never touched: it still activates.
        assert_eq!(activate(&two.a, &second).await, Ok(true));
        settled(&two, &second, None, 60).await;
        // A retired version's key: nothing of it can activate, the active one stays.
        assert_eq!(abandon(&two.b, &first).await, Ok("abandoned".into()));
        settled(&two, &second, None, 70).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_abandoned_candidate_stays_dead_after_the_sweep_and_a_new_seal_of_its_version_lives()
    {
        let two = TwoReplicas::new();
        let _api = bound_api(&two).await;
        let (first, second) = active_and_candidate(&two).await;
        assert_eq!(abandon(&two.a, &second).await, Ok("abandoned".into()));
        two.world.clock.advance(601);
        let swept = two
            .b
            .outcome("/v1/vault/sweep", &json!({ "org": first.at.org }))
            .await
            .unwrap();
        assert_eq!(
            swept["data_keys"], 0,
            "only the abandoned key was left to sweep: {swept}"
        );
        assert_eq!(activate(&two.b, &second).await, Ok(false));
        settled(&two, &first, Some(&second), 1).await;
        let fresh = two
            .seal(&two.b, second.at, &plain(&canary(5), two.now()))
            .await;
        assert_eq!(activate(&two.a, &stored(second.at, &fresh)).await, Ok(true));
        let used = use_secret(&two, &two.b, 9, second.at, &fresh.envelope, &canary(5)).await;
        assert_eq!(outcome(&used), Ok(()), "{used}");
    }
}
