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
//! # One at a time, and not often
//!
//! A rotation runs under the lease `locks/<org>/rotate`. A second call while one runs, on any
//! replica, is `X_HELPER_BUSY`: two passes never re-wrap side by side. When a rotation finished
//! or failed, the lease is kept to its expiry (`Limits::rotate_interval_secs`, 5 minutes), so the
//! next rotation of the org waits that long: each one makes every other replica load the org's
//! key again outside the per-org unwrap rule, and costs a root wrap. When a rotation stopped at
//! its deadline with data keys left (`RotateReport::complete` false), the lease is released:
//! the call that resumes it makes no new key and moves `orgkeys/<org>` only to end it.
//!
//! Other replicas keep an org key in memory for up to 5 minutes. A reader whose data key does not
//! open re-reads the object once when its generation moved (`open.rs`). A writer checks the
//! generation before it wraps (`seal`), and `activate` re-wraps a candidate that only the previous
//! key opens before the pointer names it. What is left is a candidate sealed under the old key by
//! a replica that checked before step 1 and wrote after step 3: it opens under no key, `activate`
//! refuses it with `X_SECRET_DECRYPT_FAILED`, and the active version is untouched.

use bma_keysvc::{MAX_PAGE, Precondition};
use bma_types::{Code, OrgId};
use bma_vault::managed::names::{org_key_object, parse_data_key_object};
use bma_vault::managed::{OrgKey, org_key_aad, unwrap_data_key, wrap_data_key};

use crate::names::ROTATE_LOCK;
use crate::orgkey_object::{OrgKeyObject, OrgKeys};
use crate::store::Put;
use crate::{ManagedVault, dk_object};

/// What a rotation did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotateReport {
    /// Whether the rotation ended: the old key is in no object. `false`: the deadline came with
    /// data keys still under the old key, which stays in `orgkeys/<org>` beside the new one, so
    /// everything opens. Call again to go on.
    pub complete: bool,
    /// Data keys re-wrapped under the new org key by this call.
    pub rewrapped: u64,
    /// Data key objects that opened under neither key and were left as they are. They opened
    /// under nothing before the rotation either.
    pub unreadable: u64,
}

impl ManagedVault {
    /// [`Self::rotate_org_while`] with no deadline.
    ///
    /// # Errors
    ///
    /// As [`Self::rotate_org_while`].
    pub fn rotate_org(&self, org: OrgId) -> Result<RotateReport, Code> {
        self.rotate_org_while(org, &|| true)
    }

    /// Rotates an org's key. Safe to repeat, and safe to crash in: see the module comment.
    /// `go_on` is asked before each data key is re-wrapped: when it answers `false` the call
    /// stops with [`RotateReport::complete`] false.
    ///
    /// # Errors
    ///
    /// `X_SECRET_NOT_FOUND` for an org with no key; `X_HELPER_BUSY` while another rotation of
    /// the org runs or the last one ended under `rotate_interval_secs` ago, and over the unwrap
    /// limits; `X_SECRET_VERSION_CONFLICT` when another replica moved `orgkeys/<org>` meanwhile;
    /// `X_SECRET_SOURCE_UNAVAILABLE` from the key service.
    pub fn rotate_org_while(
        &self,
        org: OrgId,
        go_on: &dyn Fn() -> bool,
    ) -> Result<RotateReport, Code> {
        let interval = self.limits.rotate_interval_secs;
        let lease = self
            .acquire_lease(org, ROTATE_LOCK, interval)
            .map_err(|code| match code {
                Code::SecretLocked => Code::HelperBusy,
                other => other,
            })?;
        let rotated = self.rotate_under_lease(org, go_on);
        match &rotated {
            // Stopped at the deadline: the resume is not a new rotation, and need not wait.
            Ok(report) if !report.complete => drop(lease),
            // Done, or failed: the next one waits out the interval.
            _ => lease.keep(),
        }
        rotated
    }

    fn rotate_under_lease(
        &self,
        org: OrgId,
        go_on: &dyn Fn() -> bool,
    ) -> Result<RotateReport, Code> {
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
        let mut report = self.rewrap_data_keys(org, &keys, go_on)?;
        if !report.complete {
            return Ok(report);
        }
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
        report.complete = true;
        Ok(report)
    }

    /// Step 2: every data key of the org that the previous key opens is wrapped under the
    /// current one, with the seal time it carries. `complete` says the listing was read to its
    /// end: at the deadline nothing further is re-wrapped and no further page is listed.
    fn rewrap_data_keys(
        &self,
        org: OrgId,
        keys: &OrgKeys,
        go_on: &dyn Fn() -> bool,
    ) -> Result<RotateReport, Code> {
        let mut report = RotateReport {
            complete: true,
            ..RotateReport::default()
        };
        let Some(previous) = &keys.previous else {
            return Ok(report);
        };
        let prefix = format!("dk/{org}/");
        let mut token: Option<String> = None;
        loop {
            let page = self.store.list_page(&prefix, token.as_deref(), MAX_PAGE)?;
            for listed in &page.items {
                if !go_on() {
                    report.complete = false;
                    return Ok(report);
                }
                self.rewrap_one(listed.name.as_str(), keys, previous, &mut report)?;
            }
            match page.next {
                Some(next) => token = Some(next),
                None => return Ok(report),
            }
        }
    }

    /// Wraps the data key object `name` under the current org key when only `previous` opens
    /// it. A name that is no data key object, and one deleted since the listing (retired or
    /// swept), are passed over.
    fn rewrap_one(
        &self,
        name: &str,
        keys: &OrgKeys,
        previous: &OrgKey,
        report: &mut RotateReport,
    ) -> Result<(), Code> {
        let Ok((address, _)) = parse_data_key_object(name) else {
            return Ok(());
        };
        let Some(object) = self.store.get(name)? else {
            return Ok(());
        };
        let Ok(stored) = dk_object::decode(&object.bytes) else {
            report.unreadable += 1;
            return Ok(());
        };
        if unwrap_data_key(&keys.current, &address, stored.wrapped).is_ok() {
            return Ok(());
        }
        let Ok(data_key) = unwrap_data_key(previous, &address, stored.wrapped) else {
            report.unreadable += 1;
            return Ok(());
        };
        let wrapped =
            self.random(|random| wrap_data_key(&keys.current, &address, &data_key, random))?;
        let wrapped = dk_object::encode(stored.sealed_at, &wrapped);
        // Losing the swap: `activate` re-wrapped it, or it was deleted. Either is fine.
        let put = self
            .store
            .put(name, &wrapped, Precondition::Matches(object.generation))?;
        if matches!(put, Put::Done(_)) {
            report.rewrapped += 1;
        }
        Ok(())
    }
}
