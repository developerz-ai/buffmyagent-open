//! External values: cached 60 seconds per item version, 256 entries at most, and evicted on
//! demand. Values we hold are never cached.
#![cfg(test)]
// A resolver crate's tests read the values it resolves.
#![allow(clippy::disallowed_methods)]

mod common;

use std::cell::Cell;
use std::time::{Duration, Instant};

use bma_resolve::cache::TTL_SECONDS;
use bma_resolve::{Cache, HelperKeyring, ResolveInput, Resolver, SecretControl, SecretRef, Source};
use bma_types::ConnectionId;
use bma_vault::ExternalSource;
use common::*;

fn call(
    world: &(FakeClock, FakeSource),
    cache: &mut Cache,
    items: &[bma_resolve::SealedItem],
    item: u8,
) {
    let helper = helper();
    let keyring = HelperKeyring::new(&helper, &WRITERS);
    let resolver = Resolver {
        keyring: &keyring,
        op: Some(&world.1 as &dyn Source),
        bw: None,
        clock: &world.0,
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
    let mut cache = Cache::new();
    call(&world, &mut cache, &items, 1);
    call(&world, &mut cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 1, "the second call is cached");
    assert_eq!(
        cache.len(),
        1,
        "only the external value: the adapter token is never cached"
    );

    world.0.0.set(1_000 + TTL_SECONDS - 1);
    call(&world, &mut cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 1);
    world.0.0.set(1_000 + TTL_SECONDS);
    call(&world, &mut cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 2, "gone after 60 s");

    cache.evict(item_id(1));
    assert!(cache.is_empty());
    call(&world, &mut cache, &items, 1);
    assert_eq!(
        world.1.calls.borrow().len(),
        3,
        "evict then resolve calls the source again"
    );
    cache.evict_all();
    call(&world, &mut cache, &items, 1);
    assert_eq!(world.1.calls.borrow().len(), 4);
}
