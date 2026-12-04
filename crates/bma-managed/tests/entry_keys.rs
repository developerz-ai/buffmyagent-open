//! Entry keys: the certificate served, overlap during a rotation, and objects that do not belong
//! together.
#![cfg(test)]

use std::sync::Arc;

use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::{KeyService, ObjectName, Precondition};
use bma_managed::testing::{KEY_ID, START, TestClock, address, plain};
use bma_managed::{EntryKeys, Limits, ManagedVault, SealRequest, provision_entry_key};
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::managed::{EntryInfo, OfflineRoot, SignedCertificate, seal_entry};

const YEAR: u64 = 365 * 86_400;
const NEXT_ID: &str = "entry-test-2";

struct Ceremony {
    keys: Arc<dyn KeyService>,
    clock: TestClock,
    root: OfflineRoot,
}

impl Ceremony {
    fn new(dir: &std::path::Path) -> Self {
        let clock = TestClock::at(START);
        Self {
            keys: Arc::new(FakeKeyService::open(dir, clock.clock()).unwrap()),
            clock,
            root: OfflineRoot::generate(&mut OsRandom).unwrap(),
        }
    }

    fn provision(&self, key_id: &str, not_before: u64, not_after: u64) -> SignedCertificate {
        let random = &mut OsRandom;
        provision_entry_key(
            &self.keys, &self.root, key_id, not_before, not_after, random,
        )
        .unwrap()
    }

    fn vault(&self, key_ids: &[&str], root: &OfflineRoot) -> ManagedVault {
        let entry_keys = EntryKeys {
            key_ids: key_ids.iter().map(|id| (*id).to_owned()).collect(),
            root_public: root.public_key(),
        };
        let limits = Limits::default();
        ManagedVault::new(
            self.keys.clone(),
            self.clock.clock(),
            Box::new(OsRandom),
            entry_keys,
            limits,
        )
        .unwrap()
    }
}

#[test]
fn the_newest_valid_certificate_is_served_and_an_overlap_key_still_opens() {
    let dir = tempfile::tempdir().unwrap();
    let ceremony = Ceremony::new(dir.path());
    let old = ceremony.provision(KEY_ID, START - YEAR, START + 30 * 86_400);
    let new = ceremony.provision(NEXT_ID, START + 86_400, START + YEAR);
    let vault = ceremony.vault(&[KEY_ID, NEXT_ID], &ceremony.root);
    // The next key is not valid yet: the old one is served.
    let served = |vault: &ManagedVault| {
        SignedCertificate::from_json_text(&vault.entry_certificate().unwrap()).unwrap()
    };
    assert_eq!(served(&vault), old);
    // A person seals to the old key while it is valid.
    let at = address(1, 7, 1);
    let entered = plain(b"not-a-real-token-0001", START);
    let key = old.verify(&ceremony.root.public_key(), START).unwrap();
    let info = EntryInfo {
        address: at,
        key_id: KEY_ID.into(),
    };
    let entry = seal_entry(&key, &info, &entered, &mut OsRandom).unwrap();

    ceremony.clock.advance(86_400);
    assert_eq!(served(&vault), new, "both valid: the newer one");
    // The entry sealed to the overlap key still opens.
    let request = SealRequest {
        address: at,
        key_id: KEY_ID,
        entry: &entry,
    };
    assert!(vault.seal(&request).is_ok());
    // A key id the sidecar is not configured to hold, though its objects exist.
    let only_new = ceremony.vault(&[NEXT_ID], &ceremony.root);
    assert_eq!(
        only_new.seal(&request).unwrap_err(),
        Code::SecretEntryKeyStale
    );
    ceremony.clock.advance(2 * YEAR);
    assert_eq!(
        vault.entry_certificate().unwrap_err(),
        Code::SecretEntryKeyStale
    );
    assert!(vault.ready().is_ok());
}

#[test]
fn a_certificate_of_another_root_or_another_key_is_not_served_and_a_key_id_names_one_key() {
    let dir = tempfile::tempdir().unwrap();
    let ceremony = Ceremony::new(dir.path());
    ceremony.provision(KEY_ID, START - 86_400, START + YEAR);
    let other_root = OfflineRoot::generate(&mut OsRandom).unwrap();
    let stale = Code::SecretEntryKeyStale;
    // The sidecar pins the root too: a certificate signed by another one is not handed out.
    let pinned_elsewhere = ceremony.vault(&[KEY_ID], &other_root);
    assert_eq!(pinned_elsewhere.entry_certificate().unwrap_err(), stale);
    // The certificate of key 2 stored under key 1's name.
    let second = ceremony.provision(NEXT_ID, START - 86_400, START + YEAR);
    let name = ObjectName::new(&format!("entrycert/{KEY_ID}")).unwrap();
    let text = second.to_json_text().unwrap();
    ceremony
        .keys
        .put(&name, text.as_bytes(), Precondition::Any)
        .unwrap();
    let vault = ceremony.vault(&[KEY_ID, "entry-missing"], &ceremony.root);
    assert_eq!(vault.entry_certificate().unwrap_err(), stale);
    // Provisioning an id twice would orphan every entry sealed to the first key.
    let random = &mut OsRandom;
    let again = provision_entry_key(
        &ceremony.keys,
        &ceremony.root,
        KEY_ID,
        START,
        START + YEAR,
        random,
    );
    assert_eq!(again.unwrap_err(), Code::SecretVersionConflict);
    // The key service not answering is not "stale": the client would wrongly blame its clock.
    let fake = FakeKeyService::open(dir.path(), ceremony.clock.clock()).unwrap();
    fake.fail_after(0);
    let down = Ceremony {
        keys: Arc::new(fake),
        clock: ceremony.clock.clone(),
        root: OfflineRoot::generate(&mut OsRandom).unwrap(),
    };
    assert_eq!(
        down.vault(&[KEY_ID], &ceremony.root)
            .entry_certificate()
            .unwrap_err(),
        Code::SecretSourceUnavailable
    );
}
