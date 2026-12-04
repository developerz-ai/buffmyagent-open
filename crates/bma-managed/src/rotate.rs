//! Org key rotation on demand (104/25 step 11, `POST /v1/vault/rotate-org`). The database is
//! untouched: only wraps in the key store change.
//!
//! | Step | Write | If it crashes after |
//! |---|---|---|
//! | 1 | `orgkeys/<org>` := `{ current: new, previous: old }`, by compare-and-swap | Both keys are in the object: every data key opens under one of them. New seals wrap under the new key |
//! | 2 | Each `dk/<org>/…` object still under the old key is re-wrapped under the new one, by compare-and-swap | As after step 1: a reader tries the current key, then the previous |
//! | 3 | `orgkeys/<org>` := `{ current: new }`, by compare-and-swap | Done: the old key is in no object |
//!
//! Calling again resumes: an object that still has a previous key means a rotation is in flight,
//! so no third key is made, the re-wrap pass runs again and step 3 ends it.
//!
//! Other replicas keep an org key in memory for up to 5 minutes. A reader whose data key does not
//! open re-reads the object once when its generation moved (`open.rs`). A writer checks the
//! generation before it wraps (`seal`), and `activate` re-wraps a candidate that only the previous
//! key opens before the pointer names it. What is left is a candidate sealed under the old key by
//! a replica that checked before step 1 and wrote after step 3: it opens under no key, `activate`
//! refuses it with `X_SECRET_DECRYPT_FAILED`, and the active version is untouched.

use bma_keysvc::Precondition;
use bma_types::{Code, OrgId};
use bma_vault::managed::names::{org_key_object, parse_data_key_object};
use bma_vault::managed::{OrgKey, org_key_aad, unwrap_data_key, wrap_data_key};

use crate::ManagedVault;
use crate::orgkey_object::{OrgKeyObject, OrgKeys};
use crate::store::Put;

/// What a rotation did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotateReport {
    /// Data keys re-wrapped under the new org key by this call.
    pub rewrapped: u64,
    /// Data key objects that opened under neither key and were left as they are. They opened
    /// under nothing before the rotation either.
    pub unreadable: u64,
}

impl ManagedVault {
    /// Rotates an org's key. Safe to repeat, and safe to crash in: see the module comment.
    ///
    /// # Errors
    ///
    /// `X_SECRET_NOT_FOUND` for an org with no key; `X_SECRET_VERSION_CONFLICT` when another
    /// replica moved `orgkeys/<org>` meanwhile (call again: it resumes); `X_HELPER_BUSY` and
    /// `X_SECRET_SOURCE_UNAVAILABLE` from the key service.
    pub fn rotate_org(&self, org: OrgId) -> Result<RotateReport, Code> {
        let keys = self.fresh_org_keys(org, false).map_err(|code| match code {
            Code::SecretDecryptFailed => Code::SecretNotFound,
            other => other,
        })?;
        let name = org_key_object(org);
        let keys = if keys.previous.is_some() {
            keys
        } else {
            let fresh = self.random(|random| OrgKey::generate(random))?;
            let object = OrgKeyObject {
                current: self.store.wrap(fresh.expose(), &org_key_aad(org)?)?,
                previous: Some(keys.object.current.clone()),
            };
            let put = self.store.put(
                &name,
                &object.to_bytes()?,
                Precondition::Matches(keys.generation),
            )?;
            let Put::Done(generation) = put else {
                return Err(Code::SecretVersionConflict);
            };
            self.install_org_keys(
                org,
                OrgKeys {
                    current: fresh,
                    // No unwrap: the old key is copied from the entry this call started from.
                    previous: Some(OrgKey::from_bytes(keys.current.expose())?),
                    object,
                    generation,
                },
            )?
        };
        let report = self.rewrap_data_keys(org, &keys)?;
        let done = OrgKeyObject {
            current: keys.object.current.clone(),
            previous: None,
        };
        let put = self.store.put(
            &name,
            &done.to_bytes()?,
            Precondition::Matches(keys.generation),
        )?;
        let Put::Done(generation) = put else {
            return Err(Code::SecretVersionConflict);
        };
        self.install_org_keys(
            org,
            OrgKeys {
                current: OrgKey::from_bytes(keys.current.expose())?,
                previous: None,
                object: done,
                generation,
            },
        )?;
        Ok(report)
    }

    /// Step 2: every data key of the org that the previous key opens is wrapped under the
    /// current one.
    fn rewrap_data_keys(&self, org: OrgId, keys: &OrgKeys) -> Result<RotateReport, Code> {
        let mut report = RotateReport::default();
        let Some(previous) = &keys.previous else {
            return Ok(report);
        };
        self.store.each(&format!("dk/{org}/"), |listed| {
            let name = listed.name.as_str();
            let Ok((address, _)) = parse_data_key_object(name) else {
                return Ok(());
            };
            // Deleted since the listing: retired or swept, nothing to carry over.
            let Some(object) = self.store.get(name)? else {
                return Ok(());
            };
            if unwrap_data_key(&keys.current, &address, &object.bytes).is_ok() {
                return Ok(());
            }
            let Ok(data_key) = unwrap_data_key(previous, &address, &object.bytes) else {
                report.unreadable += 1;
                return Ok(());
            };
            let wrapped =
                self.random(|random| wrap_data_key(&keys.current, &address, &data_key, random))?;
            // Losing the swap: `activate` re-wrapped it, or it was deleted. Either is fine.
            let put = self
                .store
                .put(name, &wrapped, Precondition::Matches(object.generation))?;
            if matches!(put, Put::Done(_)) {
                report.rewrapped += 1;
            }
            Ok(())
        })?;
        Ok(report)
    }
}
