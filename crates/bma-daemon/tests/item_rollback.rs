//! A helper never opens an older version of a private-vault item than one it opened before,
//! whatever the app says is current: across a restart too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use bma_approval::sealed::MacKey;
use bma_daemon::exec::VaultKeyring;
use bma_daemon::trust::{Trust, Writers, writer_text};
use bma_resolve::{Keyring, SealedItem, VaultKind};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, OsRandom, SecretValue, UserVaultKey,
    write_version,
};
use zeroize::Zeroizing;

const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
const ITEM: &str = "0192f0c0-7777-7000-8000-000000000001";
const OTHER_ITEM: &str = "0192f0c0-7777-7000-8000-000000000002";

fn sealed(writer: &UserVaultKey, vault: &KeyPair, item: &str, version: u64) -> SealedItem {
    let plain = ItemPlain {
        content: Content::Value(
            SecretValue::new(Zeroizing::new(b"not-a-real-value".to_vec())).unwrap(),
        ),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Bearer,
        tags: Vec::new(),
        created_by: "0192f0c0-4444-7000-8000-000000000004".into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: OrgId::from_str(ORG).unwrap(),
        item: ItemId::from_str(item).unwrap(),
        version,
    };
    let recipients = [*vault.public_key()];
    let written = write_version(writer, &address, &plain, &recipients, &mut OsRandom).unwrap();
    SealedItem {
        address,
        vault: VaultKind::Private,
        ciphertext: written.ciphertext,
        wrap: written.wraps[0].clone(),
        signer: written.signer,
        signature: written.signature,
    }
}

/// The keyring of the enrolment in `dir`, trusting `writer`, as a daemon start opens it.
fn keyring(dir: &Path, vault: &Arc<KeyPair>, writer: &UserVaultKey) -> VaultKeyring {
    let trust = Trust::open(dir, MacKey::new([7; 32])).unwrap();
    let trusted = vec![writer_text(&writer.public().signing)];
    trust
        .save_writers(&Writers {
            trusted,
            revoked: Vec::new(),
        })
        .unwrap();
    VaultKeyring::new(Arc::clone(vault), Arc::new(trust))
}

#[test]
fn an_older_version_than_one_opened_here_never_opens() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(KeyPair::generate(&mut OsRandom).unwrap());
    let writer = UserVaultKey::generate(&mut OsRandom).unwrap();
    let stranger = UserVaultKey::generate(&mut OsRandom).unwrap();
    let at = |version| sealed(&writer, &vault, ITEM, version);
    let first = keyring(dir.path(), &vault, &writer);
    assert!(first.open(&at(2)).is_ok());
    // A higher version by a writer this helper does not trust opens nothing and counts as nothing.
    assert_eq!(
        first.open(&sealed(&stranger, &vault, ITEM, 9)).err(),
        Some(Code::SecretDecryptFailed)
    );
    assert!(first.open(&at(2)).is_ok(), "the same version again");
    assert!(first.open(&at(3)).is_ok());
    assert_eq!(first.open(&at(2)).err(), Some(Code::SecretVersionConflict));
    drop(first);

    let second = keyring(dir.path(), &vault, &writer);
    assert_eq!(second.open(&at(2)).err(), Some(Code::SecretVersionConflict));
    assert!(second.open(&at(3)).is_ok());
    // Each item has its own record.
    assert!(second.open(&sealed(&writer, &vault, OTHER_ITEM, 1)).is_ok());
}
