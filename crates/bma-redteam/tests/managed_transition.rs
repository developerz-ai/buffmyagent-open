//! Attack: signed gates are turned on for a payments secret (by a regate, or by a re-entry)
//! while both replicas are warm, and the app's `POST /v1/evict` to one replica is never sent
//! (or to neither).
//!
//! Expected: before the pointer's swap neither replica opens the new envelope; from the swap,
//! with no eviction, neither replica runs a gated call under the old policy: the ungated
//! envelope is refused and the gated one needs a proof by a listed key. The sink sees only the
//! calls that were allowed.
//!
//! Defends 104/25 steps 5, 14 and 16. The old envelope has no signed gates, so what keeps a warm
//! replica from reusing its pointer for up to 5 s is the sidecar's own wiring: it reads the
//! pointer on every call (`pointer_reuse_secs: 0`). The last case holds that setting, since the
//! property rests on it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_managed::Sealed;
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::key_store::pointer;
use bma_redteam::managed_use::outcome;
use bma_redteam::reconcile::{Stored, activate};
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use http::StatusCode;
use serde_json::{Value, json};

mod managed_transition {
    use super::*;

    const URL: &str = "https://api.example.com/v1/charges";

    fn ok(_: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[("content-type", "text/plain")], b"charged")
    }

    fn charge_call(two: &TwoReplicas, n: u64, at: ManagedAddress, envelope: &[u8]) -> Value {
        with_body(managed_exec(n, two.now(), at, envelope, "POST", URL), b"{}")
    }

    async fn send(on: &Sidecar, call: &Value) -> Value {
        let result = on.exec(call).await;
        for value in [canary(1), canary(2)] {
            assert_absent(result.to_string().as_bytes(), &value);
        }
        result
    }

    /// Version 1, ungated, warm on both replicas: each has just charged through it.
    async fn warm(two: &TwoReplicas, sink: &Server) -> Stored {
        let v1 = address(1, 7, 1);
        let mut entered = plain(&canary(1), two.now());
        entered.tags = vec!["payments".into()];
        let sealed = two.seal_active(&two.a, v1, &entered).await;
        for (n, replica) in [(1, &two.a), (2, &two.b)] {
            let used = send(replica, &charge_call(two, n, v1, &sealed.envelope)).await;
            assert_eq!(outcome(&used), Ok(()), "{}: {used}", replica.name);
        }
        assert_eq!(sink.requests().len(), 2);
        Stored { at: v1, sealed }
    }

    async fn by_regate(two: &TwoReplicas, v1: &Stored, approver: &Approver) -> Sealed {
        let statement = gate_change(v1.at, Some(approver.gates(&["payment"])));
        let body = json!({
            "org": v1.at.org, "secret": v1.at.secret, "version": 1,
            "envelope": b64(&v1.sealed.envelope), "statement": b64(&statement),
        });
        sealed_of(&two.b.outcome("/v1/vault/regate", &body).await.unwrap())
    }

    async fn by_re_entry(two: &TwoReplicas, approver: &Approver) -> Sealed {
        let mut entered = plain(&canary(2), two.now());
        entered.tags = vec!["payments".into()];
        entered.signed_gates = Some(approver.gates(&["payment"]));
        two.seal(&two.a, address(1, 7, 2), &entered).await
    }

    /// The transition: `activate_on` swaps, `evict_to` alone hears of it.
    async fn transition(gated_by_regate: bool, activate_on: usize, evict_to: Option<usize>) {
        let two = TwoReplicas::new();
        let sink = two.upstream("api.example.com", BOUND_IP, ok).await;
        let approver = Approver::new(3);
        let old = warm(&two, &sink).await;
        let sealed = if gated_by_regate {
            by_regate(&two, &old, &approver).await
        } else {
            by_re_entry(&two, &approver).await
        };
        let new = Stored {
            at: address(1, 7, 2),
            sealed,
        };
        let replicas = [&two.a, &two.b];

        // Before the swap: the new envelope opens nowhere, the old policy holds.
        for (n, replica) in [(10, &two.a), (11, &two.b)] {
            let early = send(replica, &charge_call(&two, n, new.at, &new.sealed.envelope)).await;
            assert_eq!(outcome(&early), Err("X_SECRET_REVOKED".into()), "{early}");
        }
        assert_eq!(sink.requests().len(), 2);

        assert_eq!(activate(replicas[activate_on], &new).await, Ok(true));
        if let Some(to) = evict_to {
            let body = json!({ "org": old.at.org, "item_ids": [old.at.secret] });
            let (status, _) = replicas[to].post("/v1/evict", &body).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        let read = pointer(&two.b, old.at.org, old.at.secret).await.unwrap();
        assert_eq!(read["version"], 2, "{read}");

        // From the swap: no gated call runs under the old policy on either replica.
        for (n, replica) in [(20, &two.a), (21, &two.b)] {
            let stale = send(replica, &charge_call(&two, n, old.at, &old.sealed.envelope)).await;
            assert_eq!(
                outcome(&stale),
                Err("X_SECRET_REVOKED".into()),
                "{}: {stale}",
                replica.name
            );
            let bare = send(
                replica,
                &charge_call(&two, n + 10, new.at, &new.sealed.envelope),
            )
            .await;
            assert_eq!(bare["code"], "X_HELPER_APPROVAL_REFUSED", "{bare}");
            assert_eq!(bare["cause"], "missing", "{bare}");
            let mut consented = charge_call(&two, n + 20, new.at, &new.sealed.envelope);
            consented["consent"] = json!({ "confirmed_by_user": true, "attended": true });
            consented["actor"]["token_kind"] = json!("client");
            let consented = send(replica, &consented).await;
            assert_eq!(
                consented["code"], "X_HELPER_APPROVAL_REFUSED",
                "{consented}"
            );
        }
        assert_eq!(sink.requests().len(), 2, "a gated call ran without a proof");

        // The new policy is live, not just a refusal: a proof by the listed key runs, once.
        for (n, replica) in [(60, &two.a), (61, &two.b)] {
            let mut approved = charge_call(&two, n, new.at, &new.sealed.envelope);
            approved["approval"] = request_proof(&approver, &approved);
            let ran = send(replica, &approved).await;
            assert_eq!(outcome(&ran), Ok(()), "{}: {ran}", replica.name);
        }
        assert_eq!(sink.requests().len(), 4);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn regate_activated_on_a_with_a_held_eviction_to_a() {
        transition(true, 0, Some(1)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn regate_activated_on_b_with_a_held_eviction_to_b() {
        transition(true, 1, Some(0)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn re_entry_activated_on_a_with_no_eviction_at_all() {
        transition(false, 0, None).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn re_entry_activated_on_b_with_a_held_eviction_to_b() {
        transition(false, 1, Some(0)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_sidecar_reads_the_pointer_on_every_call_whatever_the_envelope() {
        // With the spec's 5 s reuse an ungated envelope cached on a warm replica would still open
        // for up to 5 s after the swap, and with it the old, ungated policy.
        assert_eq!(bma_sidecar::wiring::vault_limits().pointer_reuse_secs, 0);
    }
}
