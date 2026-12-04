//! The id space of OAuth custody is closed to the app (review round 2, B8).
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::testing::{KEY_ID, World, activation, address, plain};
use bma_managed::{ActivateRequest, RegateRequest, ReleaseRequest, SealRequest, TokenSlot};
use bma_types::Code;
use bma_vault::managed::ManagedAddress;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn key_objects(world: &World) -> Vec<String> {
    let listed = world.a.keys.list("dk/").unwrap();
    listed.iter().map(|l| l.name.as_str().to_owned()).collect()
}

/// Review round 2 (B8): the app can compute the id of an OAuth custody slot. No call the app
/// makes may seal, activate, abandon, destroy, regate or release over it.
#[test]
fn a_custody_slot_id_is_refused_by_every_call_the_app_makes() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let org = address(1, 0, 1).org;
    let slot = TokenSlot::from_digest(org, [7; 16]);
    assert!(bma_managed::names::is_custody_id(slot.secret()));
    assert!(!bma_managed::names::is_custody_id(address(1, 7, 1).secret));
    let at = ManagedAddress {
        org,
        secret: slot.secret(),
        version: 1,
    };
    let refused = Code::SecretReferenceInvalid;
    let entry = world.entry(at, &plain(VALUE, now));
    let seal = SealRequest {
        address: at,
        key_id: KEY_ID,
        entry: &entry,
    };
    assert_eq!(world.a.vault.seal(&seal).unwrap_err().code, refused);
    let sealed = world.seal(&world.a, address(1, 7, 1), &plain(VALUE, now));
    let activate = ActivateRequest {
        address: at,
        ..activation(at, &sealed)
    };
    assert_eq!(world.a.vault.activate(&activate).unwrap_err(), refused);
    assert_eq!(
        world.a.vault.abandon(&at, &sealed.dk_id).unwrap_err(),
        refused
    );
    assert_eq!(
        world.a.vault.destroy(org, slot.secret()).unwrap_err(),
        refused
    );
    let regate = RegateRequest {
        address: at,
        envelope: &sealed.envelope,
        statement: b"{}",
        signature: None,
    };
    assert_eq!(world.a.vault.regate(&regate).unwrap_err().code, refused);
    let release = ReleaseRequest {
        address: at,
        envelope: &sealed.envelope,
        device_public_key: &[4; 65],
        call_id: "call-1",
    };
    assert_eq!(world.a.vault.release(&release).unwrap_err(), refused);
    // Nothing was written for the slot: no pointer, no candidate, no tombstone.
    assert!(world.a.vault.active(org, slot.secret()).unwrap().is_none());
    assert!(
        key_objects(&world)
            .iter()
            .all(|name| !name.contains(&slot.secret().to_string()))
    );
}
