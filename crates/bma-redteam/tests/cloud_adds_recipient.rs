//! Attack: the cloud serves the list of the keys a private item is wrapped to, and puts one of its
//! own among them: with no signature, signed by itself, under the signature of a real row, vouched for
//! by a colleague it invented, or as a helper that was removed. Then it asks an unlocked vault to
//! rotate the value, or to share the item again.
//!
//! Expected: the new version has a wrap for every row the person attested and for nothing else. Judged
//! by the attacker, who holds the keys it planted and everything the vault wrote: none of the wraps
//! opens to it, and the people and helpers of the real rows each open theirs and read the new value.
//!
//! Why each row is skipped is `bma-vault`'s `attest` and `attest_chain`; what the browser writes for
//! a list of rows is its `wasm`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::canary::{canary, find};
use bma_types::{ItemId, OrgId};
use bma_vault::attest::Recipient;
use bma_vault::hpke::{Decapsulator, KeyPair, PublicKeyBytes};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, OsRandom, RecipientKind, SecretValue,
    TrustedSigners, UserVaultKey, attest, select_recipients, write_version,
};
use zeroize::Zeroizing;

mod cloud_adds_recipient {
    use super::*;

    const ORG: OrgId = OrgId::from_u128(1);
    const ITEM: ItemId = ItemId::from_u128(7);

    fn vault() -> UserVaultKey {
        UserVaultKey::generate(&mut OsRandom).unwrap()
    }

    fn device() -> KeyPair {
        KeyPair::generate(&mut OsRandom).unwrap()
    }

    /// `by` attests the helper `key` for `item`.
    fn helper_row(by: &UserVaultKey, item: ItemId, key: &KeyPair) -> Recipient {
        let kind = RecipientKind::Helper;
        attest(by, ORG, item, kind, key.public_key(), None, 100).unwrap()
    }

    fn user_row(by: &UserVaultKey, of: &UserVaultKey) -> Recipient {
        let (kind, of) = (RecipientKind::User, of.public());
        attest(by, ORG, ITEM, kind, &of.hpke, Some(&of.signing), 100).unwrap()
    }

    /// What the vault writes when it rotates the value to the rows it was served.
    fn rotated(
        me: &UserVaultKey,
        trusted: &TrustedSigners,
        rows: &[Recipient],
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let (chosen, _) = select_recipients(ORG, ITEM, rows, trusted);
        let mut keys: Vec<PublicKeyBytes> = vec![me.public().hpke];
        keys.extend(chosen.iter().map(|row| row.public_key));
        let value = SecretValue::new(Zeroizing::new(canary(2))).unwrap();
        let plain = ItemPlain {
            content: Content::Value(value),
            binding: ItemBinding {
                hosts: vec!["api.example.com".into()],
                ports: vec![443],
                allow_private: false,
                database: None,
            },
            inject: Injection::Bearer,
            tags: Vec::new(),
            created_by: "0192f0c0-4444-7000-8000-000000000004".into(),
            created_at: 1_900_000_000,
        };
        let written = write_version(me, &at(2), &plain, &keys, &mut OsRandom).unwrap();
        (written.ciphertext, written.wraps)
    }

    fn at(version: u64) -> ItemAddress {
        ItemAddress {
            org: ORG,
            item: ITEM,
            version,
        }
    }

    /// Whether `key` opens one of the wraps and reads the value with it.
    fn reads(key: &dyn Decapsulator, ciphertext: &[u8], wraps: &[Vec<u8>]) -> bool {
        wraps.iter().any(|wrap| {
            bma_vault::unwrap_item_key(&at(2), wrap, key)
                .and_then(|item_key| bma_vault::open_item(&at(2), ciphertext, &item_key))
                .is_ok_and(|plain| {
                    matches!(&plain.content, Content::Value(value) if value.expose() == canary(2))
                })
        })
    }

    #[test]
    fn no_wrap_is_made_for_a_key_the_cloud_planted() {
        let (me, colleague, invented) = (vault(), vault(), vault());
        let (mine, theirs, removed, planted) = (device(), device(), device(), device());
        let real = [
            helper_row(&me, ITEM, &mine),
            user_row(&me, &colleague),
            helper_row(&colleague, ITEM, &theirs),
        ];
        let mut trusted = TrustedSigners::new();
        trusted.trust(me.public().signing);
        trusted.revoke(*removed.public_key());

        let with_key = |row: &Recipient| Recipient {
            public_key: *planted.public_key(),
            ..row.clone()
        };
        let mut unsigned = with_key(&real[0]);
        unsigned.signature.clear();
        let mut as_mine = helper_row(&invented, ITEM, &planted);
        as_mine.signer = me.public().signing;
        let attacks = [
            vec![unsigned],
            vec![with_key(&real[0])],
            vec![with_key(&real[1])],
            vec![with_key(&real[2])],
            vec![helper_row(&invented, ITEM, &planted)],
            vec![as_mine],
            // A circle that vouches for itself.
            vec![
                user_row(&invented, &invented),
                helper_row(&invented, ITEM, &planted),
            ],
            // Real signatures: for another item of the org, and of a helper that was removed.
            vec![helper_row(&me, ItemId::from_u128(8), &planted)],
            vec![helper_row(&me, ITEM, &removed)],
        ];
        let everything = attacks.concat();
        for (n, rows) in attacks.iter().chain([&everything]).enumerate() {
            for first in [true, false] {
                // Before the real rows and after them.
                let served = if first {
                    [rows.as_slice(), &real].concat()
                } else {
                    [&real, rows.as_slice()].concat()
                };
                let (ciphertext, wraps) = rotated(&me, &trusted, &served);
                let what = format!("attack {n}, first: {first}");
                let planters: [&dyn Decapsulator; 3] =
                    [&planted, &removed, invented.decapsulator()];
                for key in planters {
                    assert!(
                        !reads(key, &ciphertext, &wraps),
                        "{what}: the attacker reads it"
                    );
                }
                assert_eq!(wraps.len(), 1 + real.len(), "{what}");
                let written = [ciphertext.as_slice(), &wraps.concat()].concat();
                assert_eq!(find(&written, &canary(2)), None, "{what}");
                let owners: [&dyn Decapsulator; 4] =
                    [me.decapsulator(), &mine, colleague.decapsulator(), &theirs];
                for key in owners {
                    assert!(
                        reads(key, &ciphertext, &wraps),
                        "{what}: a real row lost it"
                    );
                }
            }
        }
    }
}
