//! Attack: a value that lives in the person's own password manager was read a moment ago and is still
//! in the executor's cache. Then it is revoked, in one of the ways a person has: in the password
//! manager, on the connection, by a new version of the item or of the token that reads it, or by
//! taking that token's item away. The next call, inside the minute the cache keeps a value, hopes to be
//! served from it, on this executor or on its sibling, over a connection that is still open.
//!
//! Expected: once the app has told the executor (`evict`, or the row or item that says so), the call
//! is refused and the bound host hears nothing more of the old value. Before that a value revoked only
//! in the password manager is served from the cache for a minute at most: also shown here.
//!
//! A secret we hold ourselves is never cached; its revocation is `managed_destroyed`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bma_broker::{Profile, SecretBytes};
use bma_exec::{AllowAll, ExecResult, Executor, MemoryApprovals, MemoryHandles, Parts};
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::managed_use::{API_HOST, API_URL};
use bma_redteam::testing::support::{Handler, broker};
use bma_redteam::testing::*;
use bma_resolve::{Clock, Source};
use bma_types::Code;
use bma_vault::{Content, ExternalRef, ExternalSource, Injection};
use exec_support::{NOW, TestKeyring, bytes, http_request, item_id, sealed_content};
use serde_json::{Value, json};

mod revoked_secret_still_cached {
    use super::*;

    const VENDOR: &str = "my.1password.com";
    const ADAPTER: u8 = 0x20;
    const ITEM: u8 = 0x21;

    /// The password manager: the value it holds now, or none once it was revoked there.
    struct Manager(Mutex<Option<Vec<u8>>>);

    impl Source for Manager {
        fn endpoints(&self) -> Vec<(String, u16)> {
            vec![(VENDOR.into(), 443)]
        }

        fn fetch(&self, _: &str, _: &SecretBytes, _: Instant) -> Result<SecretBytes, Code> {
            let held = self.0.lock().unwrap().clone();
            held.map(SecretBytes::new).ok_or(Code::SecretNotFound)
        }
    }

    struct Moving(Arc<AtomicU64>);

    impl Clock for Moving {
        fn now(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct World {
        /// The executor and the sibling that shares its cache.
        execs: [Executor; 2],
        manager: Arc<Manager>,
        clock: Arc<AtomicU64>,
        api: Server,
    }

    async fn world() -> World {
        let (net, pki) = (Arc::new(Net::default()), Pki::new());
        let ok: Handler = Arc::new(|_| reply(200, &[], b"ok"));
        let api = Server::start(pki.server(&[API_HOST], &[b"http/1.1"]), ok).await;
        net.answer(API_HOST, &[&[BOUND_IP]]);
        net.route(BOUND_IP, api.addr);
        let manager = Arc::new(Manager(Mutex::new(Some(canary(1)))));
        let clock = Arc::new(AtomicU64::new(NOW));
        let exec = Executor::new(Parts {
            broker: broker(&net, &pki),
            keyring: Arc::new(TestKeyring),
            op: Some(manager.clone()),
            bw: None,
            clock: Arc::new(Moving(clock.clone())),
            handles: Arc::new(MemoryHandles::new()),
            gate: Arc::new(AllowAll),
            approvals: Arc::new(MemoryApprovals::default()),
            replica: "replica-a".into(),
        });
        let sibling = exec.with_profile(Profile::Cloud { deny: Vec::new() });
        World {
            execs: [exec, sibling],
            manager,
            clock,
            api,
        }
    }

    /// The item that says where the value is, or the token that reads it, at `version`.
    fn item(n: u8, version: u64) -> Value {
        let (content, host) = if n == ADAPTER {
            (value_of(b"not-a-real-vendor-token"), VENDOR)
        } else {
            let place = ExternalRef {
                source: ExternalSource::Op,
                path: "agents/example/credential".into(),
                adapter_item: item_id(ADAPTER),
            };
            (Content::External(place), API_HOST)
        };
        sealed_content(item_id(n), version, content, &[host], Injection::Bearer)
    }

    fn value_of(bytes: &[u8]) -> Content {
        let bytes = zeroize::Zeroizing::new(bytes.to_vec());
        Content::Value(bma_vault::SecretValue::new(bytes).unwrap())
    }

    /// A call whose bearer is the manager's value.
    fn call() -> Value {
        let mut call = http_request(API_URL, &[]);
        call["connection"]["secret"] = json!({
            "reference": "op://agents/example/credential", "item": item_id(ITEM).to_string(),
            "fallback": [], "revoked": false, "expires_at": null
        });
        call["items"] = json!([item(ADAPTER, 1), item(ITEM, 1)]);
        call
    }

    impl World {
        async fn send(&self, on: usize, call: &Value) -> ExecResult {
            let result = self.execs[on].run_json(&bytes(call)).await;
            assert_absent(&serde_json::to_vec(&result).unwrap(), &canary(1));
            result
        }

        /// The value is in the cache, and used from it by both.
        async fn warm(&self) {
            for on in [0, 1, 0] {
                let result = self.send(on, &call()).await;
                assert!(result.code.is_none(), "{result:?}");
            }
            assert_eq!(self.sent(1), 3);
        }

        /// Requests the bound host received with the value `n`: 1 is the one that was revoked.
        fn sent(&self, n: u32) -> usize {
            let bearer = format!("Bearer {}", String::from_utf8(canary(n)).unwrap());
            let sent = self.api.requests();
            let old = |request: &&Recorded| request.header("authorization") == Some(&bearer);
            sent.iter().filter(old).count()
        }

        /// Both refuse `call` with `code`, and the bound host hears nothing.
        async fn refused(&self, what: &str, call: impl Fn() -> Value, code: Code) {
            let heard = self.api.connections();
            for on in [0, 1] {
                let result = self.send(on, &call()).await;
                assert_eq!(self.api.connections(), heard, "{what}: {result:?}");
                assert_eq!(result.code, Some(code), "{what}: {result:?}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_revoked_in_the_password_manager_is_gone_once_evicted_or_a_minute_old() {
        for evicted in [true, false] {
            let world = world().await;
            world.warm().await;
            *world.manager.0.lock().unwrap() = None;
            // Nobody told the executor: a minute at most, and this is the minute.
            assert!(world.send(1, &call()).await.code.is_none());
            assert_eq!(world.sent(1), 4);
            if evicted {
                world.execs[0].evict(&[item_id(ITEM)]);
            } else {
                world.clock.fetch_add(60, Ordering::SeqCst);
            }
            world
                .refused("revoked there", call, Code::SecretNotFound)
                .await;
            // A new value in its place is read and sent: the old one never again.
            *world.manager.0.lock().unwrap() = Some(canary(2));
            for on in [0, 1] {
                assert!(world.send(on, &call()).await.code.is_none());
            }
            assert_eq!((world.sent(1), world.sent(2)), (4, 2));
            assert_eq!(world.api.requests().len(), 6);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_the_row_or_its_items_say_counts_at_once_whatever_is_cached() {
        let world = world().await;
        world.warm().await;
        // The password manager would still answer: these refusals are the executor's.
        let marked = |name: &'static str, value: Value| {
            move || {
                let mut call = call();
                call["connection"]["secret"][name] = value.clone();
                call
            }
        };
        let revoked = marked("revoked", json!(true));
        world.refused("the row", revoked, Code::SecretRevoked).await;
        let expired = marked("expires_at", json!(NOW));
        world
            .refused("its expiry", expired, Code::SecretExpired)
            .await;
        let without = || {
            let mut call = call();
            call["items"] = json!([item(ITEM, 1)]);
            call
        };
        world
            .refused("no token to read it with", without, Code::SecretNotFound)
            .await;
        // They refuse what is marked and no more: the same call without a mark is served.
        for on in [0, 1] {
            assert!(world.send(on, &call()).await.code.is_none());
        }
        assert_eq!(world.sent(1), 5);
        // A new version of the item, or of the token, is another entry: the manager is asked again.
        *world.manager.0.lock().unwrap() = None;
        for (token, place) in [(1, 2), (2, 1)] {
            let what = format!("token {token}, item {place}");
            let rotated = || {
                let mut call = call();
                call["items"] = json!([item(ADAPTER, token), item(ITEM, place)]);
                call
            };
            world.refused(&what, rotated, Code::SecretNotFound).await;
        }
        assert_eq!(world.sent(1), 5);
    }
}
