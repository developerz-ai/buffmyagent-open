//! The adapter token and the sealed path: the token goes only to a source endpoint the
//! adapter's own sealed binding admits, an older adapter version is not replayed, and a sealed
//! path outside the reference grammar is never fetched.
#![cfg(test)]

mod common;

use bma_resolve::{HelperKeyring, SealedItem};
use bma_types::Code;
use bma_vault::ExternalSource;
use common::flow::*;
use common::*;

fn adapter_world(adapter_host: &str) -> (World, Vec<SealedItem>) {
    let world = World::new(Ok(FETCHED));
    let items = vec![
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
            &plain(value(TOKEN), adapter_host),
            &world.helper,
        ),
    ];
    (world, items)
}

#[test]
fn a_wildcard_binding_admits_exactly_one_more_label() {
    for host in [
        "1password.com",
        "a.b.1password.com",
        "my.1password.com.example",
        "my-1password.com",
    ] {
        let (mut world, items) = adapter_world("*.1password.com");
        world.op.endpoints = vec![(host.to_owned(), 443)];
        let keyring = HelperKeyring::new(&world.helper, &WRITERS);
        assert_eq!(
            world
                .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
                .unwrap_err(),
            Code::SecretBindingMismatch,
            "{host}"
        );
        assert!(world.op.calls.borrow().is_empty());
    }
}

#[test]
fn a_source_with_no_endpoint_or_another_port_gets_no_token() {
    for endpoints in [vec![], vec![("my.1password.com".to_owned(), 8443)]] {
        let (mut world, items) = adapter_world("*.1password.com");
        world.op.endpoints = endpoints;
        let keyring = HelperKeyring::new(&world.helper, &WRITERS);
        assert_eq!(
            world
                .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
                .unwrap_err(),
            Code::SecretBindingMismatch
        );
        assert!(world.op.calls.borrow().is_empty());
    }
}

#[test]
fn an_older_adapter_version_is_not_replayed() {
    let (world, items) = adapter_world("my.1password.com");
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let rotated = [(item_id(3), 2)];
    let reference = op(item_id(2));
    let mut call = input(&reference, &[], &[], &items);
    call.current = &rotated;
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretVersionConflict
    );
    assert!(world.op.calls.borrow().is_empty());
}

#[test]
fn a_sealed_path_outside_the_grammar_is_not_fetched() {
    for path in ["a/../c", "a/b/c?x=1", "v/%2F/f", "a/b", "a/b/c/d/e"] {
        let world = World::new(Ok(FETCHED));
        let items = [
            sealed(
                ORG,
                item_id(2),
                &plain(
                    external(ExternalSource::Op, path, item_id(3)),
                    "api.example.com",
                ),
                &world.helper,
            ),
            sealed(
                ORG,
                item_id(3),
                &plain(value(TOKEN), "my.1password.com"),
                &world.helper,
            ),
        ];
        let keyring = HelperKeyring::new(&world.helper, &WRITERS);
        assert_eq!(
            world
                .resolve(&keyring, &input(&op(item_id(2)), &[], &[], &items))
                .unwrap_err(),
            Code::SecretReferenceInvalid,
            "{path}"
        );
        assert!(world.op.calls.borrow().is_empty());
    }
}
