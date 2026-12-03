//! What a person at the machine may do (local access is trusted by contract). The command files
//! `approvers list|remove|repair` and `gates show|set|strict` in `bma-cli` (`105/06`'s command
//! tree) are thin wrappers over these.

use std::fs;
use std::io;

use serde::Serialize;

use crate::consumed::Consumed;
use crate::gates::{ConsentFromCloud, GateSet, InvalidSet};
use crate::pins::{Pins, Tier};
use crate::sealed::{self, MacKey, WriteError};
use crate::store::TrustDir;

/// One row of `approvers list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApproverRow {
    /// Device id.
    pub device: String,
    /// Person.
    pub user: String,
    /// Name.
    pub name: String,
    /// Tiers its keys release.
    pub tiers: Vec<Tier>,
    /// `pair` or the device that added it.
    pub added_by: String,
    /// `active`, `suspended` or `revoked`.
    pub state: &'static str,
}

/// `approvers list`: every pin, tombstones included.
#[must_use]
pub fn approvers_list(pins: &Pins) -> Vec<ApproverRow> {
    pins.pins
        .iter()
        .map(|pin| ApproverRow {
            device: pin.device.clone(),
            user: pin.user.clone(),
            name: pin.name.clone(),
            tiers: pin.keys.iter().map(|key| key.tier).collect(),
            added_by: pin.added_by.clone(),
            state: if pin.revoked_at.is_some() {
                "revoked"
            } else if pin.suspended {
                "suspended"
            } else {
                "active"
            },
        })
        .collect()
}

/// `approvers remove <device>`: revokes for good, keeps the tombstone. `false` when no such pin.
pub fn approvers_remove(pins: &mut Pins, device: &str, now: u64) -> bool {
    pins.revoke(device, now)
}

/// Lifts a cloud suspend on a pin that is not revoked. `false` when there is nothing to lift.
pub fn approvers_restore(pins: &mut Pins, device: &str) -> bool {
    let pin = pins
        .pins
        .iter_mut()
        .find(|pin| pin.device == device && pin.revoked_at.is_none() && pin.suspended);
    pin.map(|pin| pin.suspended = false).is_some()
}

/// Why `approvers repair` could not run.
#[derive(Debug, thiserror::Error)]
pub enum RepairError {
    /// There is no pin file.
    #[error("there is no pin file to repair: run buffmyagent pair")]
    Missing,
    /// The body is not a pin store at all.
    #[error("the pin file is not readable: run buffmyagent pair")]
    Unreadable,
    /// The disk refused.
    #[error("the pin file could not be written: {0}")]
    Write(#[from] WriteError),
    /// The disk refused.
    #[error("the pin file could not be read: {0}")]
    Read(#[from] io::Error),
}

/// `approvers repair`, step one: what the pin file holds, MAC unchecked, for the person to read.
///
/// # Errors
///
/// No file, or a body that is not a pin store.
pub fn approvers_repair_preview(dir: &TrustDir) -> Result<Pins, RepairError> {
    let file = match fs::read(dir.pins_path()) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(RepairError::Missing),
        Err(error) => return Err(error.into()),
    };
    sealed::body_unverified(&file)
        .and_then(|body| serde_json::from_slice(body).ok())
        .ok_or(RepairError::Unreadable)
}

/// `approvers repair`, step two, after the person said yes: seals what they read under the key.
///
/// # Errors
///
/// The disk refused.
pub fn approvers_repair_confirm(
    dir: &TrustDir,
    key: &MacKey,
    ledger: &Consumed,
    pins: &Pins,
) -> Result<(), RepairError> {
    dir.save_pins(key, ledger, pins)?;
    Ok(())
}

/// `gates set <file>`: replaces the set with the file's rules, `rev` one above the stored one.
///
/// # Errors
///
/// The file's set is not valid.
pub fn gates_set(current: &GateSet, mut replacement: GateSet) -> Result<GateSet, InvalidSet> {
    replacement.rev = current.rev.saturating_add(1);
    replacement.validate()?;
    Ok(replacement)
}

/// `gates strict on|off`: `on` refuses relayed consent, so every matching call needs a proof.
#[must_use]
pub fn gates_strict(current: &GateSet, on: bool) -> GateSet {
    let mut next = current.clone();
    next.consent_from_cloud = if on {
        ConsentFromCloud::Refuse
    } else {
        ConsentFromCloud::Honour
    };
    if next != *current {
        next.rev = current.rev.saturating_add(1);
    }
    next
}
