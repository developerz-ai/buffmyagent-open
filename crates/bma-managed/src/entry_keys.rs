//! Entry keys (104/25 key hierarchy and step 12): the P-256 HPKE pairs a browser, phone or helper
//! seals an entry to. The private half rests as `entry/<key id>`, wrapped by the root with the
//! additional data `entry_key_aad`; its certificate, signed by the offline root, rests beside it
//! as `entrycert/<key id>`. 112's ceremony writes both; [`provision_entry_key`] does the same for
//! development and tests.
//!
//! The sidecar is told which key ids to hold ([`EntryKeys`]). During a yearly rotation it holds
//! two: entries sealed to either open, and [`ManagedVault::entry_certificate`] serves the newest
//! one valid now.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_keysvc::{KeyService, Precondition};
use bma_types::Code;
use bma_vault::Random;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::managed::names::entry_key_object;
use bma_vault::managed::{EntryCertificate, OfflineRoot, SignedCertificate, entry_key_aad};

use crate::names::entry_certificate_object;
use crate::store::{Put, Store};
use crate::{ManagedVault, locked};

/// Which entry keys this sidecar holds, and the root that must have signed their certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryKeys {
    /// The key ids, each one object-name segment. An entry sealed to any other id is refused.
    pub key_ids: Vec<String>,
    /// The offline root's Ed25519 public key.
    pub root_public: [u8; 32],
}

pub(crate) struct LoadedEntryKey {
    pub(crate) pair: KeyPair,
    pub(crate) certificate: SignedCertificate,
}

/// The configured ids and the pairs loaded so far.
pub(crate) struct EntryKeyring {
    pub(crate) config: EntryKeys,
    loaded: Mutex<HashMap<String, Arc<LoadedEntryKey>>>,
}

impl EntryKeyring {
    pub(crate) fn new(config: EntryKeys) -> Self {
        Self {
            config,
            loaded: Mutex::default(),
        }
    }
}

impl ManagedVault {
    /// The entry key `key_id`, loaded once.
    ///
    /// `X_SECRET_ENTRY_KEY_STALE` for an id this sidecar is not configured to hold, or whose
    /// objects are missing or do not belong together.
    pub(crate) fn entry_key(&self, key_id: &str) -> Result<Arc<LoadedEntryKey>, Code> {
        let stale = Code::SecretEntryKeyStale;
        if !self.entry.config.key_ids.iter().any(|id| id == key_id) {
            return Err(stale);
        }
        if let Some(key) = locked(&self.entry.loaded)?.get(key_id) {
            return Ok(key.clone());
        }
        let wrapped = self.store.get(&entry_key_object(key_id)?)?.ok_or(stale)?;
        let text = self
            .store
            .get(&entry_certificate_object(key_id)?)?
            .ok_or(stale)?;
        let certificate = std::str::from_utf8(&text.bytes)
            .map_err(|_| stale)
            .and_then(SignedCertificate::from_json_text)?;
        let secret = self.store.unwrap(&wrapped.bytes, &entry_key_aad(key_id)?)?;
        let pair = KeyPair::from_secret_bytes(&secret)?;
        // The root's signature, whatever today's date: an overlap key past its dates still opens
        // entries sealed while it was valid. Dates are checked when a certificate is served.
        let signed = certificate.verify(
            &self.entry.config.root_public,
            certificate.certificate.not_before,
        )?;
        if signed.key_id() != key_id || signed.public_key() != pair.public_key() {
            return Err(stale);
        }
        let key = Arc::new(LoadedEntryKey { pair, certificate });
        locked(&self.entry.loaded)?.insert(key_id.to_owned(), key.clone());
        Ok(key)
    }

    /// `GET /v1/key`: the signed certificate of the newest entry key valid now, as JSON.
    ///
    /// # Errors
    ///
    /// `X_SECRET_ENTRY_KEY_STALE` when no configured key is inside its dates;
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the key service does not answer.
    pub fn entry_certificate(&self) -> Result<String, Code> {
        let now = self.now();
        let mut newest: Option<Arc<LoadedEntryKey>> = None;
        for key_id in &self.entry.config.key_ids {
            let key = match self.entry_key(key_id) {
                Ok(key) => key,
                Err(Code::SecretEntryKeyStale) => continue,
                Err(code) => return Err(code),
            };
            let dates = &key.certificate.certificate;
            let valid = (dates.not_before..=dates.not_after).contains(&now);
            let newer = newest
                .as_ref()
                .is_none_or(|best| dates.not_before > best.certificate.certificate.not_before);
            if valid && newer {
                newest = Some(key);
            }
        }
        newest
            .ok_or(Code::SecretEntryKeyStale)?
            .certificate
            .to_json_text()
    }
}

/// Makes an entry key pair and writes both of its objects: what 112's ceremony does with the real
/// root. For development and tests.
///
/// # Errors
///
/// `X_SECRET_VERSION_CONFLICT` when `entry/<key id>` exists already (a key id names one key for
/// good); `X_SECRET_VALUE_INVALID` for a key id that is not a segment or dates out of order; and
/// the key service's refusals.
pub fn provision_entry_key(
    keys: &Arc<dyn KeyService>,
    root: &OfflineRoot,
    key_id: &str,
    not_before: u64,
    not_after: u64,
    random: &mut dyn Random,
) -> Result<SignedCertificate, Code> {
    let store = Store(keys.clone());
    let pair = KeyPair::generate(random)?;
    let signed = root.sign(EntryCertificate {
        key_id: key_id.to_owned(),
        public_key: *pair.public_key(),
        not_before,
        not_after,
    })?;
    let wrapped = store.wrap(&pair.secret_bytes()[..], &entry_key_aad(key_id)?)?;
    let created = store.put(
        &entry_key_object(key_id)?,
        &wrapped,
        Precondition::CreateOnly,
    )?;
    if created == Put::Conflict {
        return Err(Code::SecretVersionConflict);
    }
    store.put(
        &entry_certificate_object(key_id)?,
        signed.to_json_text()?.as_bytes(),
        Precondition::Any,
    )?;
    Ok(signed)
}
