//! A reader never guesses: an unknown format or suite byte, and an Argon2 cost under the floor
//! or over the ceiling, are refused before any decryption work.
#![cfg(test)]

mod common;

use bma_types::Code;
use bma_vault::envelope::{self, KdfCost};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{ItemKey, UserVaultKey, open_item, seal_item, unwrap_item_key, wrap_item_key};
use common::{ITEM, ORG, VALUE, address, stream, value_plain};

const PASSPHRASE: &str = "a long enough passphrase";

fn with_cost(envelope: &[u8], memory_kib: u32, passes: u32, lanes: u32) -> Vec<u8> {
    let mut out = envelope.to_vec();
    out[18..22].copy_from_slice(&memory_kib.to_be_bytes());
    out[22..26].copy_from_slice(&passes.to_be_bytes());
    out[26..30].copy_from_slice(&lanes.to_be_bytes());
    out
}

#[test]
fn a_weak_argon2_cost_is_refused() {
    let uvk = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let envelope =
        envelope::seal_passphrase(&uvk, PASSPHRASE, KdfCost::FLOOR, &mut stream(2, 28)).unwrap();
    for (m, t, p) in [
        (8 * 1024, 3, 1),
        (32 * 1024 - 1, 2, 1),
        (64 * 1024, 1, 1),
        (64 * 1024, 3, 0),
        (2 * 1024 * 1024, 3, 1),
        (64 * 1024, 11, 1),
        (64 * 1024, 3, 5),
    ] {
        assert_eq!(
            envelope::open_passphrase(&with_cost(&envelope, m, t, p), PASSPHRASE, &uvk.public())
                .unwrap_err(),
            Code::SecretFormatUnsupported,
            "m={m} t={t} p={p}"
        );
    }
    // A cost changed within the admitted range is a different key: it does not open either.
    assert_eq!(
        envelope::open_passphrase(
            &with_cost(&envelope, 40 * 1024, 2, 1),
            PASSPHRASE,
            &uvk.public()
        )
        .unwrap_err(),
        Code::SecretDecryptFailed
    );
    let weak = KdfCost {
        memory_kib: 8 * 1024,
        passes: 3,
        lanes: 1,
    };
    assert_eq!(
        envelope::seal_passphrase(&uvk, PASSPHRASE, weak, &mut stream(2, 28)).unwrap_err(),
        Code::SecretFormatUnsupported
    );
}

#[test]
fn an_unknown_format_or_suite_byte_is_refused() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let sealed = seal_item(&home, &value_plain(VALUE), &key, &mut stream(1, 12)).unwrap();
    let helper = KeyPair::derive(&[1; 32]).unwrap();
    let wrap = wrap_item_key(&home, &key, helper.public_key(), &mut stream(5, 32)).unwrap();
    let uvk = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let recovery = bma_vault::RecoveryKey::generate(&mut stream(4, 32)).unwrap();
    let envelope = envelope::seal_recovery(&uvk, &recovery, &mut stream(6, 12)).unwrap();
    for (byte, value) in [(0, 0x02), (0, 0x00), (1, 0x02), (1, 0xff)] {
        let mut item = sealed.clone();
        item[byte] = value;
        assert_eq!(
            open_item(&home, &item, &key).unwrap_err(),
            Code::SecretFormatUnsupported
        );
        let mut changed = wrap.clone();
        changed[byte] = value;
        assert_eq!(
            unwrap_item_key(&home, &changed, &helper).unwrap_err(),
            Code::SecretFormatUnsupported
        );
    }
    let mut changed = envelope.clone();
    changed[0] = 0x02;
    assert_eq!(
        envelope::open_recovery(&changed, &recovery, &uvk.public()).unwrap_err(),
        Code::SecretFormatUnsupported
    );
    assert_eq!(
        open_item(&home, &[0x01], &key).unwrap_err(),
        Code::SecretDecryptFailed
    );
}
