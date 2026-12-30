//! Attack: a call that ran is sent again: byte for byte, or under its id with another URL and body;
//! many times at once; through another door than the first time (a step of a batch, the test call of a
//! secret); and once more after its `exp` has passed, or for the first time then.
//!
//! Expected on the replica that ran it: `X_BROKER_REQUEST_REPLAYED` for a known id,
//! `X_BROKER_REQUEST_EXPIRED` past `exp`, and the bound host hears each id at most once. Judged by
//! what that host received, so a refusal that comes after the request went out is a failure here.
//!
//! What a person approved runs once on all replicas together: `bma-sidecar`'s `signed_gate`. An
//! entry and a setup link that are used twice are `managed_entry_reuse` and `form_replay`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::answers::post_clean;
use bma_redteam::canary::canary;
use bma_redteam::managed_use::{API_URL, bound_api};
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

        /// `call` through door `n`: the code it is refused with, `None` when it ran.
        async fn send(&self, door: usize, call: &Value) -> Option<String> {
            // A batch has an id of its own: only the step's is used again.
            self.batches.set(self.batches.get() + 1);
            let id = format!("02{:024}", self.batches.get());
            let (path, body) = match door {
                0 => ("/v1/exec", call.clone()),
                1 => (
                    "/v1/exec/batch",
                    json!({
                        "v": 1, "id": id, "org": call["org"], "project": PROJECT,
                        "steps": [{ "id": "a", "exec": call }],
                    }),
                ),
                _ => ("/v1/vault/test", json!({ "call": call })),
            };
            let answer = post_clean(&self.two.a, path, &body, &canary(1)).await;
            let code = match door {
                1 => &answer["steps"][0]["result"]["code"],
                _ => &answer["code"],
            };
            code.as_str().map(str::to_owned)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_id_runs_once_whatever_is_sent_under_it_and_through_whichever_door() {
        let world = world().await;
        let mut n = 0;
        for first in 0..3 {
            for second in 0..3 {
                n += 1;
                let call = world.call(n);
                let what = format!("door {first}, then door {second}");
                assert_eq!(world.send(first, &call).await, None, "{what}");
                let heard = world.api.requests().len();
                let mut other = call.clone();
                other["request"]["url"] = json!("https://api.example.com/v1/others");
                other["nonce"] = world.call(n + 500)["nonce"].clone();
                for again in [&call, &other] {
                    let code = world.send(second, again).await;
                    assert_eq!(world.api.requests().len(), heard, "sent again: {what}");
                    assert_eq!(code.as_deref(), Some(REPLAYED), "{what}");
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
                match answer["code"].as_str() {
                    None => ran += 1,
                    Some(code) => assert_eq!(code, REPLAYED, "{answer}"),
                }
            }
            assert_eq!((ran, world.api.requests().len()), (1, round));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn past_its_exp_a_call_runs_neither_again_nor_for_the_first_time() {
        let world = world().await;
        for door in 0..3 {
            let n = 10 * (door as u64 + 1);
            let (ran, late, at_the_second) = (world.call(n), world.call(n + 1), world.call(n + 2));
            assert_eq!(world.send(door, &ran).await, None);
            let heard = world.api.requests().len();
            // `exp` itself is past: 300 seconds from when the calls were made.
            world.two.world.clock.advance(300);
            for call in [&ran, &late, &at_the_second] {
                let code = world.send(door, call).await;
                assert_eq!(world.api.requests().len(), heard, "door {door}");
                assert_eq!(code.as_deref(), Some(EXPIRED), "door {door}");
            }
            // The refusal is the time's: the next call, made now, runs.
            assert_eq!(world.send(door, &world.call(n + 3)).await, None);
        }
    }
}
