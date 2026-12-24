//! Vendor references: the source is read with the adapter token, a fallback is tried on
//! `X_SECRET_SOURCE_UNAVAILABLE` only, and an adapter is never itself external.
#![cfg(test)]
// A resolver crate's tests read the values it resolves.
#![allow(clippy::disallowed_methods)]

mod common;

use bma_resolve::{HelperKeyring, Reference, SealedItem, SecretRef};
use bma_types::Code;
use bma_vault::ExternalSource;
use common::flow::*;
use common::*;

fn vendor_items(world: &World) -> Vec<SealedItem> {
    vec![
        sealed(
            ORG,
            item_id(2),
            &plain(
                external(ExternalSource::Op, "agents/example/credential", item_id(9)),
                "api.example.com",
            ),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(9),
            &plain(value(TOKEN), "my.1password.com"),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(1),
            &plain(value(VALUE), "api.example.com"),
            &world.helper,
        ),
    ]
}

#[test]
fn an_external_reference_reads_its_source_with_the_adapter_token() {
    let world = World::new(Ok(FETCHED));
    let items = vendor_items(&world);
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let row = ["api.example.com".to_owned()];
    let resolved = world
        .resolve(&keyring, &input(&op(item_id(2)), &[], &row, &items))
        .unwrap();
    assert_eq!(resolved.secret.expose(), FETCHED);
    // Both are named: the reference's item and the one whose token read it.
    assert_eq!(resolved.item_id, item_id(2));
    assert_eq!(
        resolved.adapter,
        Some((item_id(9), items[1].address.version))
    );
    assert_eq!(
        *world.op.calls.borrow(),
        [("agents/example/credential".to_owned(), TOKEN.to_vec())]
    );
    // A scheme that does not match the sealed item is refused.
    let wrong = SecretRef {
        reference: "bw://agents/example/value".parse().unwrap(),
        item: item_id(2),
    };
    assert_eq!(
        world
            .resolve(&keyring, &input(&wrong, &[], &row, &items))
            .unwrap_err(),
        Code::SecretReferenceInvalid
    );
    let wrong = SecretRef {
        reference: Reference::Bma { name: "x".into() },
        item: item_id(2),
    };
    assert_eq!(
        world
            .resolve(&keyring, &input(&wrong, &[], &row, &items))
            .unwrap_err(),
        Code::SecretReferenceInvalid
    );
}

#[test]
fn a_fallback_is_tried_on_source_unavailable_only() {
    let world = World::new(Err(Code::SecretSourceUnavailable));
    let items = vendor_items(&world);
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let fallback = [bma(item_id(1))];
    let resolved = world
        .resolve(&keyring, &input(&op(item_id(2)), &fallback, &[], &items))
        .unwrap();
    assert_eq!((resolved.secret.expose(), resolved.answered_by), (VALUE, 1));

    let missing = World::new(Err(Code::SecretNotFound));
    let items = vendor_items(&missing);
    let keyring = HelperKeyring::new(&missing.helper, &WRITERS);
    assert_eq!(
        missing
            .resolve(&keyring, &input(&op(item_id(2)), &fallback, &[], &items))
            .unwrap_err(),
        Code::SecretNotFound
    );
    // A binding mismatch is final too, whatever the fallback says.
    let evil = ["evil.net".to_owned()];
    assert_eq!(
        world
            .resolve(&keyring, &input(&op(item_id(2)), &fallback, &evil, &items))
            .unwrap_err(),
        Code::SecretBindingMismatch
    );
    // Every reference unavailable: unavailable.
    let all = [op(item_id(2))];
    assert_eq!(
        world
            .resolve(&keyring, &input(&op(item_id(2)), &all, &[], &items))
            .unwrap_err(),
        Code::SecretSourceUnavailable
    );
}

#[test]
fn an_adapter_must_be_a_value_so_depth_stops_at_two() {
    let world = World::new(Ok(FETCHED));
    let items = [
        sealed(
            ORG,
            item_id(2),
            &plain(
                external(ExternalSource::Op, "a/b/c", item_id(3)),
                "api.example.com",
            ),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(3),
            &plain(
                external(ExternalSource::Op, "a/b/d", item_id(2)),
                "my.1password.com",
            ),
            &world.helper,
        ),
    ];
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    assert_eq!(
        world
            .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
            .unwrap_err(),
        Code::SecretReferenceInvalid
    );
    assert!(world.op.calls.borrow().is_empty());
}

#[test]
fn an_adapter_token_goes_only_to_hosts_its_binding_admits() {
    let world = World::new(Ok(FETCHED));
    // The external item names a value bound to another service as its adapter.
    let items = [
        sealed(
            ORG,
            item_id(2),
            &plain(
                external(ExternalSource::Op, "a/b/c", item_id(3)),
                "api.example.com",
            ),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(3),
            &plain(value(TOKEN), "payments.example.com"),
            &world.helper,
        ),
    ];
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    assert_eq!(
        world
            .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
            .unwrap_err(),
        Code::SecretBindingMismatch
    );
    assert!(
        world.op.calls.borrow().is_empty(),
        "the token was not handed to the source"
    );
    // A wildcard binding admits one more label, no fewer and no more.
    let items = [
        sealed(
            ORG,
            item_id(2),
            &plain(
                external(ExternalSource::Op, "a/b/c", item_id(3)),
                "api.example.com",
            ),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(3),
            &plain(value(TOKEN), "*.1password.com"),
            &world.helper,
        ),
    ];
    assert!(
        world
            .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
            .is_ok()
    );
}
