//! Bytes as an item ciphertext and a key wrap (104/06), opened with a fixed key and a fixed
//! recipient.
//!
//! Asserts: no panic, and nothing opens: random input never authenticates, so neither a key nor
//! a plaintext comes back. The seeds are real ciphertexts and wraps sealed under another item
//! key and for another recipient: the right shape, never one mutation away from opening here.

#![no_main]

use std::str::FromStr;

use bma_types::{ItemId, OrgId};
use bma_vault::hpke::KeyPair;
use bma_vault::{ItemAddress, ItemKey, open_item, unwrap_item_key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let address = ItemAddress {
        org: OrgId::from_str("0192f0c0-1111-7000-8000-000000000001").expect("org"),
        item: ItemId::from_str("0192f0c0-7777-7000-8000-000000000007").expect("item"),
        version: 1,
    };
    // Two bytes, little endian: where the ciphertext ends and the wrap starts.
    let Some((at, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let at = usize::from(u16::from_le_bytes(*at));
    let (ciphertext, wrap) = rest.split_at(at.min(rest.len()));
    let key = ItemKey::from_bytes(&[7; 32]).expect("key");
    assert!(
        open_item(&address, ciphertext, &key).is_err(),
        "a ciphertext opened"
    );
    let recipient = KeyPair::derive(&[9; 32]).expect("recipient");
    assert!(
        unwrap_item_key(&address, wrap, &recipient).is_err(),
        "a wrap opened"
    );
    assert!(
        open_item(&address, data, &key).is_err(),
        "the whole input opened"
    );
});
