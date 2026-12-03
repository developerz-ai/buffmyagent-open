//! External values: cached 60 seconds per item version, 256 entries at most, and evicted on
//! demand. Values we hold are never cached.
#![cfg(test)]
// A resolver crate's tests read the values it resolves.
#![allow(clippy::disallowed_methods)]

mod common;

use std::cell::Cell;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use bma_broker::SecretBytes;
use bma_types::Code;

use bma_resolve::cache::TTL_SECONDS;
use bma_resolve::{Cache, HelperKeyring, ResolveInput, Resolver, SecretControl, SecretRef, Source};
use bma_types::ConnectionId;
use bma_vault::ExternalSource;
use common::*;

fn call(
    world: &(FakeClock, FakeSource),
    cache: &Cache,
    items: &[bma_resolve::SealedItem],
    item: u8,
) {
    resolve_with(&world.0, &world.1, cache, items, item);
}

fn resolve_with(
    clock: &FakeClock,
    source: &dyn Source,
    cache: &Cache,
    items: &[bma_resolve::SealedItem],
    item: u8,
) {
    let helper = helper();
    let keyring = HelperKeyring::new(&helper, &WRITERS);
    let resolver = Resolver {
        keyring: &keyring,
        op: Some(source),
        bw: None,
        clock,
    };
    let reference = SecretRef {
        reference: "op://agents/example/credential".parse().unwrap(),
        item: item_id(item),
    };
    let input = ResolveInput {
        org: org(ORG),
        connection_id: ConnectionId::from_u128(3),
        reference: &reference,
        fallback: &[],
        control: SecretControl::default(),
        row_hosts: &[],
        items,
        // Every item at its sealed version, as the app sends it. Leaked: test lifetime only.
        current: Box::leak(
            items
                .iter()
                .map(|item| (item.address.item, item.address.version))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        deadline: Instant::now() + Duration::from_secs(10),
    };
    assert_eq!(
        resolver.resolve(&input, cache).unwrap().secret.expose(),
        FETCHED
    );
}

fn items(count: u8) -> Vec<bma_resolve::SealedItem> {
    let helper = helper();
    let mut items = vec![sealed(
        ORG,
        item_id(0),
        &plain(value(TOKEN), "my.1password.com"),
        &helper,
    )];
    for n in 1..=count {
        items.push(sealed(
            ORG,
            item_id(n),
            &plain(
                external(ExternalSource::Op, "a/b/c", item_id(0)),
                "api.example.com",
            ),
            &helper,
        ));
    }
    items
}

#[test]
fn a_value_is_served_from_the_cache_until_it_expires_or_is_evicted() {
    let world = (
        FakeClock(Cell::new(1_000)),
        FakeSource::answering(Ok(FETCHED)),
    );
    let items = items(1);
    let cache = Cache::new();
    call(&world, &cache, &items, 1);
    call(&world, &cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 1, "the second call is cached");
    assert_eq!(
        cache.len(),
        1,
        "only the external value: the adapter token is never cached"
    );

    world.0.0.set(1_000 + TTL_SECONDS - 1);
    call(&world, &cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 1);
    world.0.0.set(1_000 + TTL_SECONDS);
    call(&world, &cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 2, "gone after 60 s");

    cache.evict(item_id(1));
    assert!(cache.is_empty());
    call(&world, &cache, &items, 1);
    assert_eq!(
        world.1.calls.borrow().len(),
        3,
        "evict then resolve calls the source again"
    );
    cache.evict_all();
    call(&world, &cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 4);
}

/// A source that says it has started, then waits (at most 5 s) to be let go.
struct Stalled {
    entered: Sender<()>,
    release: Receiver<()>,
}

impl Source for Stalled {
    fn endpoints(&self) -> Vec<(String, u16)> {
        vec![("my.1password.com".into(), 443)]
    }

    fn fetch(&self, _: &str, _: &SecretBytes, _: Instant) -> Result<SecretBytes, Code> {
        let _ = self.entered.send(());
        let _ = self.release.recv_timeout(Duration::from_secs(5));
        Ok(SecretBytes::new(FETCHED.to_vec()))
    }
}

#[test]
fn a_stalled_source_does_not_hold_up_another_call_on_the_same_cache() {
    let cache = Cache::new();
    let items = items(2);
    let (entered, started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| {
            let source = Stalled {
                entered,
                release: released,
            };
            resolve_with(&FakeClock(Cell::new(1_000)), &source, &cache, &items, 1);
        });
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        // The slow call is inside its fetch now. Another item resolves at once.
        let at = Instant::now();
        let world = (
            FakeClock(Cell::new(1_000)),
            FakeSource::answering(Ok(FETCHED)),
        );
        call(&world, &cache, &items, 2);
        let took = at.elapsed();
        release.send(()).unwrap();
        slow.join().unwrap();
        assert!(
            took < Duration::from_secs(2),
            "waited {took:?} on the slow call"
        );
    });
    assert_eq!(cache.len(), 2);
}
