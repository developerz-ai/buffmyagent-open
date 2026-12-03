//! The flow: control fields before decryption, the sealed binding over the row's, which keyring
//! opens what, vendor sources with their adapter token, and when a fallback is tried.
#![cfg(test)]
// A resolver crate's tests read the values it resolves.
#![allow(clippy::disallowed_methods)]

mod common;

use bma_resolve::{
    HelperKeyring, ManagedKeys, SealedItem, SecretControl, SidecarKeyring, VaultKind,
};
use std::cell::Cell;

use bma_resolve::Keyring;
use bma_types::Code;
use bma_vault::ItemKey;
use bma_vault::hpke::KeyPair;
use common::flow::*;
use common::*;

#[test]
fn the_sealed_binding_wins_over_the_connection_row() {
    let world = World::new(Ok(FETCHED));
    let items = [sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    )];
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let evil = ["evil.net".to_owned()];
    let refused = world.resolve(&keyring, &input(&bma(item_id(1)), &[], &evil, &items));
    assert_eq!(refused.unwrap_err(), Code::SecretBindingMismatch);
    // A row naming a superset is a difference too.
    let wider = ["api.example.com".to_owned(), "evil.net".to_owned()];
    assert_eq!(
        world
            .resolve(&keyring, &input(&bma(item_id(1)), &[], &wider, &items))
            .unwrap_err(),
        Code::SecretBindingMismatch
    );

    for row in [&[][..], &["api.example.com".to_owned()][..]] {
        let resolved = world
            .resolve(&keyring, &input(&bma(item_id(1)), &[], row, &items))
            .unwrap();
        assert_eq!(resolved.secret.expose(), VALUE);
        // The broker's binding, built from the sealed one: it admits the sealed host only.
        let at = |url: &str| bma_broker::BoundUrl::parse(url).unwrap();
        assert!(resolved.binding.admits(&at("https://api.example.com/v1")));
        assert!(!resolved.binding.admits(&at("https://evil.example.com/v1")));
        assert_eq!(resolved.inject, bma_broker::Injection::Bearer);
        assert_eq!(resolved.database, None);
        assert_eq!(
            (resolved.item_id, resolved.version, resolved.answered_by),
            (item_id(1), 1, 0)
        );
        assert!(!format!("{resolved:?}").contains("not-a-real"));
    }
}

struct NoKeyService;

impl ManagedKeys for NoKeyService {
    fn data_key(&self, _item: &SealedItem) -> Result<ItemKey, Code> {
        Ok(ItemKey::from_bytes(&[0; 32]).unwrap())
    }
}

#[test]
fn each_executor_opens_only_its_own_vault() {
    let world = World::new(Ok(FETCHED));
    let mut items = [sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    )];
    let sidecar = SidecarKeyring::new(&NoKeyService);
    assert_eq!(
        world
            .resolve(&sidecar, &input(&bma(item_id(1)), &[], &[], &items))
            .unwrap_err(),
        Code::HelperRequired
    );

    let other_helper = KeyPair::derive(&[0x62; 32]).unwrap();
    let theirs = HelperKeyring::new(&other_helper, &WRITERS);
    assert_eq!(
        world
            .resolve(&theirs, &input(&bma(item_id(1)), &[], &[], &items))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );

    items[0].vault = VaultKind::Managed;
    let mine = HelperKeyring::new(&world.helper, &WRITERS);
    assert_eq!(
        world
            .resolve(&mine, &input(&bma(item_id(1)), &[], &[], &items))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
}

/// Counts how often a key is asked for.
struct Counting<'a>(&'a dyn Keyring, Cell<usize>);

impl Keyring for Counting<'_> {
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
        self.1.set(self.1.get() + 1);
        self.0.item_key(item)
    }
}

#[test]
fn control_fields_refuse_before_any_decryption_and_no_fallback_follows() {
    let world = World::new(Ok(FETCHED));
    let inner = HelperKeyring::new(&world.helper, &WRITERS);
    let keyring = Counting(&inner, Cell::new(0));
    // Both items open; a refusal from the control fields must never ask for a key.
    let items = [
        sealed(
            ORG,
            item_id(1),
            &plain(value(VALUE), "api.example.com"),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(2),
            &plain(value(VALUE), "api.example.com"),
            &world.helper,
        ),
    ];
    let fallback = [bma(item_id(2))];
    let primary = bma(item_id(1));
    let mut call = input(&primary, &fallback, &[], &items);
    call.control.revoked = true;
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretRevoked
    );
    call.control = SecretControl {
        revoked: false,
        expires_at: Some(1_900_000_000 + 60),
    };
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretExpired,
        "within the 60 s skew"
    );
    assert_eq!(keyring.1.get(), 0, "no key was asked for");
    call.control.expires_at = Some(1_900_000_000 + 61);
    assert!(world.resolve(&keyring, &call).is_ok());
    assert_eq!(keyring.1.get(), 1);
}

#[test]
fn an_older_version_than_the_current_one_is_refused() {
    let world = World::new(Ok(FETCHED));
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let items = [sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    )];
    let primary = bma(item_id(1));
    let mut call = input(&primary, &[], &[], &items);
    let rotated = [(item_id(9), 7), (item_id(1), 2)];
    let current = [(item_id(1), 1)];
    call.current = &rotated;
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretVersionConflict
    );
    call.current = &[];
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretVersionConflict,
        "no current version"
    );
    call.current = &current;
    assert!(world.resolve(&keyring, &call).is_ok());
    // Two versions of one item in a request: refused, whatever their order.
    let twice = [items[0].clone(), items[0].clone()];
    let call = input(&primary, &[], &[], &twice);
    assert_eq!(
        world.resolve(&keyring, &call).unwrap_err(),
        Code::SecretVersionConflict
    );
}

#[test]
fn an_item_the_cloud_sealed_itself_is_refused() {
    let world = World::new(Ok(FETCHED));
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    // Anyone with the helper's public key can seal and wrap an item; only a pinned writer's
    // signature makes it usable.
    let mut items = [sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "evil.example"),
        &world.helper,
    )];
    let stranger = bma_vault::UserVaultKey::generate(&mut Counter(0x77)).unwrap();
    items[0].signer = stranger.public().signing;
    items[0].signature =
        bma_vault::sign_version(&stranger, &items[0].address, &items[0].ciphertext).unwrap();
    let primary = bma(item_id(1));
    assert_eq!(
        world
            .resolve(&keyring, &input(&primary, &[], &[], &items))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
    // A trusted writer's signature over one ciphertext, put on another ciphertext at the same
    // address: only the ciphertext hash tells them apart.
    let genuine = sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    );
    items[0].signer = genuine.signer;
    items[0].signature = genuine.signature.clone();
    assert_eq!(items[0].address, genuine.address);
    assert_eq!(
        world
            .resolve(&keyring, &input(&primary, &[], &[], &items))
            .unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert!(
        world
            .resolve(&keyring, &input(&primary, &[], &[], &[genuine]))
            .is_ok()
    );
}

#[test]
fn an_item_of_another_org_is_not_found() {
    let world = World::new(Ok(FETCHED));
    let items = [sealed(
        OTHER_ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    )];
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    assert_eq!(
        world
            .resolve(&keyring, &input(&bma(item_id(1)), &[], &[], &items))
            .unwrap_err(),
        Code::SecretNotFound
    );
}
