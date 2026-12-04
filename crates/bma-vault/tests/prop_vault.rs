//! Properties of sealing and wrapping (104/18): open(seal(x)) is x; one flipped bit of the
//! ciphertext, the wrap or an AAD input (org, item, version) fails to open; any other
//! recipient's key fails to unwrap.

#![cfg(all(test, not(target_arch = "wasm32")))]

mod common;

use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    ItemAddress, ItemKey, ItemPlain, open_item, seal_item, unwrap_item_key, wrap_item_key,
};
use common::{Scripted, value_of, value_plain};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

fn uuid(bits: u128) -> String {
    let hex = format!("{bits:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn address(org: u128, item: u128, version: u64) -> ItemAddress {
    common::address(&uuid(org), &uuid(item), version)
}

/// What a sealed item is made of: the address, the item key, the value, the random bytes.
#[derive(Clone, Debug)]
struct Sealed {
    org: u128,
    item: u128,
    version: u64,
    key: [u8; 32],
    value: Vec<u8>,
    random: Vec<u8>,
}

fn sealed() -> impl Strategy<Value = Sealed> {
    (
        any::<u128>(),
        any::<u128>(),
        1u64..=1 << 40,
        any::<[u8; 32]>(),
        prop::collection::vec(any::<u8>(), 4..200),
        prop::collection::vec(any::<u8>(), 64),
    )
        .prop_map(|(org, item, version, key, value, random)| Sealed {
            org,
            item,
            version,
            key,
            value,
            random,
        })
}

fn same(left: &ItemPlain, right: &ItemPlain) -> bool {
    value_of(left) == value_of(right)
        && left.binding == right.binding
        && left.inject == right.inject
        && left.tags == right.tags
        && (&left.created_by, left.created_at) == (&right.created_by, right.created_at)
}

/// A one-bit change to an AAD input: a bit of the org or the item, or another version.
fn moved(case: &Sealed, which: u8, bit: u32) -> ItemAddress {
    match which % 3 {
        0 => address(case.org ^ (1 << (bit % 128)), case.item, case.version),
        1 => address(case.org, case.item ^ (1 << (bit % 128)), case.version),
        _ => address(case.org, case.item, case.version ^ (1 << (bit % 40))),
    }
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_vault.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_vault_open_of_seal_is_the_plaintext(case in sealed()) {
        let home = address(case.org, case.item, case.version);
        let key = ItemKey::from_bytes(&case.key).unwrap();
        let plain = value_plain(&case.value);
        let ciphertext = seal_item(&home, &plain, &key, &mut Scripted(case.random.clone())).unwrap();
        prop_assert!(same(&open_item(&home, &ciphertext, &key).unwrap(), &plain));
    }

    #[test]
    fn prop_vault_one_flipped_bit_fails_to_open(case in sealed(), at in any::<prop::sample::Index>(), bit in 0u32..8, which in any::<u8>(), aad_bit in any::<u32>()) {
        let home = address(case.org, case.item, case.version);
        let key = ItemKey::from_bytes(&case.key).unwrap();
        let ciphertext = seal_item(&home, &value_plain(&case.value), &key, &mut Scripted(case.random.clone())).unwrap();
        let mut flipped = ciphertext.clone();
        flipped[at.index(ciphertext.len())] ^= 1 << bit;
        prop_assert!(open_item(&home, &flipped, &key).is_err());
        let elsewhere = moved(&case, which, aad_bit);
        prop_assume!(elsewhere.version >= 1);
        prop_assert!(open_item(&elsewhere, &ciphertext, &key).is_err());
    }

    #[test]
    fn prop_vault_a_wrap_opens_only_for_its_recipient_and_address(
        case in sealed(), ikm in any::<[u8; 32]>(), other in any::<[u8; 32]>(),
        at in any::<prop::sample::Index>(), bit in 0u32..8, which in any::<u8>(), aad_bit in any::<u32>(),
    ) {
        prop_assume!(ikm != other);
        let recipient = KeyPair::derive(&ikm).unwrap();
        let home = address(case.org, case.item, case.version);
        let key = ItemKey::from_bytes(&case.key).unwrap();
        let wrap = wrap_item_key(&home, &key, recipient.public_key(), &mut Scripted(case.random.clone())).unwrap();
        // The unwrapped key is the item key: it opens what the item key sealed.
        let ciphertext = seal_item(&home, &value_plain(&case.value), &key, &mut Scripted(case.random.clone())).unwrap();
        let unwrapped = unwrap_item_key(&home, &wrap, &recipient).unwrap();
        prop_assert!(open_item(&home, &ciphertext, &unwrapped).is_ok());

        let mut flipped = wrap.clone();
        flipped[at.index(wrap.len())] ^= 1 << bit;
        prop_assert!(unwrap_item_key(&home, &flipped, &recipient).is_err());
        prop_assert!(unwrap_item_key(&home, &wrap, &KeyPair::derive(&other).unwrap()).is_err());
        let elsewhere = moved(&case, which, aad_bit);
        prop_assume!(elsewhere.version >= 1);
        prop_assert!(unwrap_item_key(&elsewhere, &wrap, &recipient).is_err());
    }
}
