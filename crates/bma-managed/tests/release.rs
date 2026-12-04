//! Release to a browser extension: only a listed device key, only with the switch, never a
//! guarded tag, once per call id.
#![cfg(test)]

use bma_managed::testing::{World, address, plain};
use bma_managed::{ReleaseRequest, release_info};
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::format::sha256_hex;
use bma_vault::hpke::{self, Decapsulator, KeyPair};
use bma_vault::managed::ManagedAddress;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn request<'a>(
    address: ManagedAddress,
    envelope: &'a [u8],
    device: &'a KeyPair,
    call_id: &'a str,
) -> ReleaseRequest<'a> {
    ReleaseRequest {
        address,
        envelope,
        device_public_key: device.public_key(),
        call_id,
    }
}

#[test]
fn a_listed_device_opens_the_release_for_its_call_and_nobody_else_gets_one() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let device = KeyPair::generate(&mut OsRandom).unwrap();
    let other = KeyPair::generate(&mut OsRandom).unwrap();
    let at = address(1, 7, 1);
    let mut switched = plain(VALUE, now);
    switched.extension_keys_sha256 = vec![sha256_hex(device.public_key())];
    let sealed = world.seal_active(&world.a, at, &switched);

    // A key that is not listed, and a point that is not on the curve.
    let unlisted = request(at, &sealed.envelope, &other, "call-1");
    assert_eq!(
        world.b.vault.release(&unlisted).unwrap_err(),
        Code::SecretNotGranted
    );
    let off_curve = ReleaseRequest {
        device_public_key: &[4; 65],
        ..unlisted
    };
    assert_eq!(
        world.b.vault.release(&off_curve).unwrap_err(),
        Code::SecretValueInvalid
    );
    // A secret without the switch.
    let plain_at = address(1, 8, 1);
    let unswitched = world.seal_active(&world.a, plain_at, &plain(VALUE, now));
    assert_eq!(
        world
            .b
            .vault
            .release(&request(plain_at, &unswitched.envelope, &device, "call-1"))
            .unwrap_err(),
        Code::SecretNotGranted
    );

    let released = world
        .b
        .vault
        .release(&request(at, &sealed.envelope, &device, "call-1"))
        .unwrap();
    assert!(!released.windows(VALUE.len()).any(|w| w == VALUE));
    let (enc, ciphertext) = released[2..].split_first_chunk::<65>().unwrap();
    let info = release_info(&at, "call-1").unwrap();
    let opened = hpke::open(&device, enc, &info, &[], ciphertext).unwrap();
    assert_eq!(&opened[..], VALUE);
    // Bound to its call id and to that device.
    let elsewhere = release_info(&at, "call-2").unwrap();
    assert!(hpke::open(&device, enc, &elsewhere, &[], ciphertext).is_err());
    assert!(hpke::open(&other, enc, &info, &[], ciphertext).is_err());
    // One release per call id, on any replica.
    assert_eq!(
        world
            .a
            .vault
            .release(&request(at, &sealed.envelope, &device, "call-1"))
            .unwrap_err(),
        Code::BrokerRequestReplayed
    );
    assert!(
        world
            .a
            .vault
            .release(&request(at, &sealed.envelope, &device, "call-2"))
            .is_ok()
    );
}

#[test]
fn a_retired_envelope_and_a_guarded_tag_release_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let device = KeyPair::generate(&mut OsRandom).unwrap();
    let listed = vec![sha256_hex(device.public_key())];
    // `prod`, `production`, `payments` and `deploy` cannot have the switch: such an entry is not
    // sealed at all.
    for tag in ["prod", "production", "payments", "deploy"] {
        let mut guarded = plain(VALUE, now);
        guarded.tags = vec![tag.into()];
        guarded.extension_keys_sha256 = listed.clone();
        let at = address(1, 9, 1);
        let info = bma_vault::managed::EntryInfo {
            address: at,
            key_id: bma_managed::testing::KEY_ID.into(),
        };
        let certificate = world.a.vault.entry_certificate().unwrap();
        let key = bma_vault::managed::SignedCertificate::from_json_text(&certificate)
            .unwrap()
            .verify(&world.root.public_key(), now)
            .unwrap();
        assert_eq!(
            bma_vault::managed::seal_entry(&key, &info, &guarded, &mut OsRandom).unwrap_err(),
            Code::SecretValueInvalid,
            "{tag}"
        );
    }
    // The old version of a secret releases nothing once a new one is active, on a warm replica.
    let v1 = address(1, 7, 1);
    let mut switched = plain(VALUE, now);
    switched.extension_keys_sha256 = listed;
    let old = world.seal_active(&world.a, v1, &switched);
    world
        .b
        .vault
        .release(&request(v1, &old.envelope, &device, "call-1"))
        .unwrap();
    world.seal_active(&world.a, address(1, 7, 2), &plain(VALUE, now));
    assert_eq!(
        world
            .b
            .vault
            .release(&request(v1, &old.envelope, &device, "call-2"))
            .unwrap_err(),
        Code::SecretRevoked
    );
}
