//! Attack: a call that ran is sent again: byte for byte, or under its id with another URL and body;
//! many times at once; through another door than the first time (a step of a batch, the test call of a
//! secret); and once more after its `exp` has passed, or for the first time then.
//!
//! Expected on the replica that ran it: `X_BROKER_REQUEST_REPLAYED` for a known id,
//! `X_BROKER_REQUEST_EXPIRED` past `exp`, and the bound host hears each id at most once. Judged by
//! what that host received, so a refusal that comes after the request went out is a failure here, and
//! so is a first call that did not arrive there with its secret: nothing was sent again then.
//!
//! What a person approved runs once on all replicas together: `bma-sidecar`'s `signed_gate`. An
//! entry and a setup link that are used twice are `managed_entry_reuse` and `form_replay`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::doors::{DOORS, outcome, through};
use bma_redteam::managed_use::{API_URL, bound_api, carried};
use bma_redteam::testing::*;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod replay {
    use super::*;

    const REPLAYED: &str = "X_BROKER_REQUEST_REPLAYED";
    const EXPIRED: &str = "X_BROKER_REQUEST_EXPIRED";

    struct World {
        two: TwoReplicas,
        api: Server,
        at: ManagedAddress,
        envelope: Vec<u8>,
        batches: std::cell::Cell<u64>,
    }

    async fn world() -> World {
        let two = TwoReplicas::new();
        let api = bound_api(&two).await;
        let at = address(1, 7, 1);
        let entered = plain(&canary(1), two.now());
        let envelope = two.seal_active(&two.a, at, &entered).await.envelope;
        World {
            two,
            api,
            at,
            envelope,
            batches: std::cell::Cell::new(0),
        }
    }

    impl World {
        fn call(&self, n: u64) -> Value {
            managed_exec(n, self.two.now(), self.at, &self.envelope, "GET", API_URL)
        }

        /// Requests the bound host received, each with the secret.
        fn heard(&self) -> usize {
            carried(&self.api, &canary(1))
        }

        /// What came of `call` through `door`.
        async fn send(&self, door: &str, call: &Value) -> Result<(), String> {
            // A batch has an id of its own: only the step's is used again.
            self.batches.set(self.batches.get() + 1);
            let body = through(door, call, self.batches.get());
            let answer = post_clean(&self.two.a, door, &body, &canary(1)).await;
            outcome(door, &answer)
        }

        /// `call` runs through `door`: the bound host hears it, once.
        async fn runs(&self, door: &str, call: &Value) {
            let before = self.heard();
            assert_eq!(self.send(door, call).await, Ok(()), "{door}");
            assert_eq!(self.heard(), before + 1, "{door}: not sent");
        }

        /// `call` is refused with `code` by `door`, and the bound host hears nothing.
        async fn refused(&self, door: &str, call: &Value, code: &str, what: &str) {
            let before = self.heard();
            let said = self.send(door, call).await;
            assert_eq!(self.heard(), before, "sent: {what}");
            assert_eq!(said, Err(code.to_owned()), "{what}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_id_runs_once_whatever_is_sent_under_it_and_through_whichever_door() {
        let world = world().await;
        let mut n = 0;
        for first in DOORS {
            for second in DOORS {
                n += 1;
                let call = world.call(n);
                world.runs(first, &call).await;
                let mut other = call.clone();
                other["request"]["url"] = json!("https://api.example.com/v1/others");
                other["nonce"] = world.call(n + 500)["nonce"].clone();
                for again in [&call, &other] {
                    let what = format!("{first}, then {second}");
                    world.refused(second, again, REPLAYED, &what).await;
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sent_many_times_at_once_it_still_runs_once() {
        let world = world().await;
        for round in 1..=10_usize {
            let call = world.call(round as u64);
            let sends = (0..16).map(|_| {
                let (router, call) = (world.two.a.router.clone(), call.to_string());
                tokio::spawn(async move {
                    let request = http::Request::post("/v1/exec")
                        .header("content-type", "application/json")
                        // Without it each reserves the most a body may take, and a few are too many.
                        .header("content-length", call.len())
                        .header("authorization", format!("Bearer {TOKEN}"))
                        .body(axum::body::Body::from(call))
                        .unwrap();
                    let answer = tower::ServiceExt::oneshot(router, request).await.unwrap();
                    let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
                    serde_json::from_slice::<Value>(&body.unwrap()).unwrap()
                })
            });
            let mut ran = 0;
            for send in sends.collect::<Vec<_>>() {
                let answer = send.await.unwrap();
                match outcome("/v1/exec", &answer) {
                    Ok(()) => ran += 1,
                    Err(code) => assert_eq!(code, REPLAYED, "{answer}"),
                }
            }
            assert_eq!((ran, world.heard()), (1, round));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn past_its_exp_a_call_runs_neither_again_nor_for_the_first_time() {
        let world = world().await;
        for (door, n) in DOORS.into_iter().zip([10, 20, 30]) {
            let (ran, late, later) = (world.call(n), world.call(n + 1), world.call(n + 2));
            world.runs(door, &ran).await;
            // `exp` itself is past: 300 seconds from when the calls were made.
            world.two.world.clock.advance(300);
            for call in [&ran, &late] {
                world.refused(door, call, EXPIRED, door).await;
            }
            world.two.world.clock.advance(1);
            world.refused(door, &later, EXPIRED, door).await;
            // The refusal is the time's: the next call, made now, runs.
            world.runs(door, &world.call(n + 3)).await;
        }
    }
}
