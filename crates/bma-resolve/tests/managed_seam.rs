//! The managed seam: the sidecar's keyring hands a managed item to the managed vault, which opens
//! it, and what the vault says about gates and release reaches the executor.
#![cfg(test)]

mod common;

use bma_resolve::{ManagedKeys, Opened, SealedItem, SidecarKeyring, VaultKind};
use bma_types::Code;
use bma_vault::managed::SignedGates;
use common::flow::*;
use common::*;

struct Revoked;

impl ManagedKeys for Revoked {
    fn open_managed(&self, _item: &SealedItem) -> Result<Opened, Code> {
        Err(Code::SecretRevoked)
    }
}

/// A managed vault that opens anything to one fixed plaintext, with gates.
struct GatedVault;

fn gates() -> SignedGates {
    SignedGates::new(vec!["ab".repeat(32)], vec!["destroy_data".into()]).unwrap()
}

impl ManagedKeys for GatedVault {
    fn open_managed(&self, item: &SealedItem) -> Result<Opened, Code> {
        assert_eq!(item.ciphertext, b"an envelope");
        Ok(Opened {
            plain: plain(value(VALUE), "api.example.com"),
            signed_gates: Some(gates()),
            extension_keys_sha256: vec!["cd".repeat(32)],
        })
    }
}

#[test]
fn the_sidecar_hands_a_managed_item_to_the_managed_vault_and_keeps_its_gates() {
    let world = World::new(Ok(FETCHED));
    let mut items = [sealed(
        ORG,
        item_id(1),
        &plain(value(VALUE), "api.example.com"),
        &world.helper,
    )];
    items[0].vault = VaultKind::Managed;
    items[0].ciphertext = b"an envelope".to_vec();
    // The request's wrap, signer and signature mean nothing for a managed item.
    items[0].wrap.clear();
    items[0].signature.clear();
    let resolved = world
        .resolve(
            &SidecarKeyring::new(&GatedVault),
            &input(&bma(item_id(1)), &[], &[], &items),
        )
        .unwrap();
    assert_eq!(resolved.signed_gates, Some(gates()));
    assert_eq!(resolved.extension_keys_sha256, ["cd".repeat(32)]);
    assert_eq!(resolved.hosts, ["api.example.com"]);
    // A refusal of the managed vault is the call's refusal.
    assert_eq!(
        world
            .resolve(
                &SidecarKeyring::new(&Revoked),
                &input(&bma(item_id(1)), &[], &[], &items),
            )
            .unwrap_err(),
        Code::SecretRevoked
    );
}
