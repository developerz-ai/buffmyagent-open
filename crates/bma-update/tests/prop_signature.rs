//! A signature file is read before anything is known of who sent it: no bytes make it panic, and none
//! but the signer's own make it count.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_update::sshsig::{public_key, verifies};
use bma_update::verify::KEYS;
use proptest::prelude::*;
use support::{key, sign};

proptest! {
    #[test]
    fn prop_any_bytes_are_no_signature(bytes: Vec<u8>, text in ".*") {
        let public = key().verifying_key();
        let armored = format!(
            "-----BEGIN SSH SIGNATURE-----\n{text}\n-----END SSH SIGNATURE-----\n"
        );
        prop_assert!(!verifies(&public, KEYS, b"file", &bytes));
        prop_assert!(!verifies(&public, KEYS, b"file", armored.as_bytes()));
        prop_assert!(public_key(&text).is_none());
    }

    #[test]
    fn prop_a_cut_or_changed_signature_does_not_count(at in 0usize..290, other: u8) {
        let signer = key();
        let whole = sign(&signer, KEYS, b"file");
        let at = at.min(whole.len() - 1);
        prop_assert!(!verifies(&signer.verifying_key(), KEYS, b"file", &whole[..at]));
        // A changed byte may be white space for white space, or lie in the key that is not read.
        let mut changed = whole.clone();
        changed[at] = other;
        prop_assert!(!verifies(&key().verifying_key(), KEYS, b"file", &changed));
        prop_assert!(!verifies(&signer.verifying_key(), KEYS, b"another", &changed));
    }
}
