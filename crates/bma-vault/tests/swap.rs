//! A ciphertext, wrap or envelope moved to another item, version, org, recipient or key does not
//! open: every one of them is bound to where it belongs.
#![cfg(test)]

mod common;

use bma_types::Code;
use bma_vault::envelope::{self, KdfCost};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{ItemKey, UserVaultKey, open_item, seal_item, unwrap_item_key, wrap_item_key};
use common::{ITEM, ORG, OTHER_ITEM, OTHER_ORG, VALUE, address, stream, value_of, value_plain};

#[test]
fn an_item_opens_only_at_its_own_address() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let sealed = seal_item(&home, &value_plain(VALUE), &key, &mut stream(1, 12)).unwrap();
    assert_eq!(value_of(&open_item(&home, &sealed, &key).unwrap()), VALUE);
    for elsewhere in [
        address(ORG, OTHER_ITEM, 1),
        address(ORG, ITEM, 2),
        address(OTHER_ORG, ITEM, 1),
    ] {
        assert_eq!(
            open_item(&elsewhere, &sealed, &key).unwrap_err(),
            Code::SecretDecryptFailed
        );
    }
    let other_key = ItemKey::from_bytes(&[4; 32]).unwrap();
    assert_eq!(
        open_item(&home, &sealed, &other_key).unwrap_err(),
        Code::SecretDecryptFailed
    );
}

#[test]
fn every_changed_byte_of_an_item_fails() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let sealed = seal_item(&home, &value_plain(VALUE), &key, &mut stream(1, 12)).unwrap();
    for at in 2..sealed.len() {
        let mut changed = sealed.clone();
        changed[at] ^= 0x01;
        assert_eq!(
            open_item(&home, &changed, &key).unwrap_err(),
            Code::SecretDecryptFailed,
            "byte {at}"
        );
    }
    for cut in [0, 1, 2, 13, sealed.len() - 1] {
        assert!(
            open_item(&home, &sealed[..cut], &key).is_err(),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_wrap_opens_only_for_its_recipient_and_address() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let helper = KeyPair::derive(&[1; 32]).unwrap();
    let other_helper = KeyPair::derive(&[2; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let wrap = wrap_item_key(&home, &key, helper.public_key(), &mut stream(5, 32)).unwrap();
    assert!(unwrap_item_key(&home, &wrap, &helper).is_ok());
    assert_eq!(
        unwrap_item_key(&home, &wrap, &other_helper).unwrap_err(),
        Code::SecretDecryptFailed
    );
    for elsewhere in [
        address(ORG, OTHER_ITEM, 1),
        address(ORG, ITEM, 2),
        address(OTHER_ORG, ITEM, 1),
    ] {
        assert_eq!(
            unwrap_item_key(&elsewhere, &wrap, &helper).unwrap_err(),
            Code::SecretDecryptFailed
        );
    }
    let mut changed = wrap.clone();
    changed[40] ^= 1;
    assert_eq!(
        unwrap_item_key(&home, &changed, &helper).unwrap_err(),
        Code::SecretDecryptFailed
    );
}

#[test]
fn an_envelope_of_one_key_does_not_open_as_another() {
    let mine = UserVaultKey::generate(&mut stream(10, 64)).unwrap();
    let theirs = UserVaultKey::generate(&mut stream(90, 64)).unwrap();
    let passphrase = "a long enough passphrase";
    let envelope =
        envelope::seal_passphrase(&theirs, passphrase, KdfCost::FLOOR, &mut stream(7, 28)).unwrap();
    // The cloud hands back another user's envelope for my key: it does not open as mine.
    assert_eq!(
        envelope::open_passphrase(&envelope, passphrase, &mine.public()).unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert_eq!(
        envelope::open_passphrase(&envelope, "the wrong passphrase", &theirs.public()).unwrap_err(),
        Code::SecretDecryptFailed
    );
    // A device envelope presented as a recovery one is another kind: refused before any work.
    let device = KeyPair::derive(&[8; 32]).unwrap();
    let device_envelope =
        envelope::seal_device(&mine, device.public_key(), &mut stream(3, 32)).unwrap();
    let recovery = bma_vault::RecoveryKey::generate(&mut stream(4, 32)).unwrap();
    assert_eq!(
        envelope::open_recovery(&device_envelope, &recovery, &mine.public()).unwrap_err(),
        Code::SecretFormatUnsupported
    );
    assert_eq!(
        envelope::open_device(&device_envelope, &device, &theirs.public()).unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert!(envelope::open_device(&device_envelope, &device, &mine.public()).is_ok());
}
