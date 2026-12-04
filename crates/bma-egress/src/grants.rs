//! [`Grants`]: `grants.json`, the team switch. A connection granted to a teammate runs on the
//! owner's PC only when the owner turned that on here, per connection; off by default. Written by
//! `buffmyagent egress grants on|off <connection>` at the machine only.
//!
//! | File | Read as |
//! |---|---|
//! | missing | nothing on |
//! | `{ "connections": [uuid] }`, no other field | those connections on |
//! | anything else: unsealed, tampered or rolled back ([`crate::seal`]), not that shape | nothing on ([`Grants::unreadable`] says so) |

use std::collections::BTreeSet;
use std::path::Path;

use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::seal::{self, Read};
use crate::store::{WriteError, locked};

/// The file name inside the enrolment's directory.
pub const GRANTS_FILE: &str = "grants.json";

const MAX_BYTES: u64 = 256 * 1024;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    connections: Vec<ConnectionId>,
}

fn read(dir: &Path) -> Result<Option<File>, ()> {
    let bytes = match seal::read(dir, GRANTS_FILE, MAX_BYTES) {
        Read::Missing => return Ok(None),
        Read::Body(bytes) => bytes,
        Read::Tampered => return Err(()),
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    serde_json::from_value(value).map(Some).map_err(|_| ())
}

/// The team switch of one enrolment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    on: BTreeSet<ConnectionId>,
    unreadable: bool,
}

impl Grants {
    /// Reads `grants.json` in `enrolment_dir`. Never fails: see the module table.
    #[must_use]
    pub fn load(enrolment_dir: &Path) -> Self {
        match read(enrolment_dir) {
            Ok(file) => Self {
                on: file.unwrap_or_default().connections.into_iter().collect(),
                unreadable: false,
            },
            Err(()) => Self {
                on: BTreeSet::new(),
                unreadable: true,
            },
        }
    }

    /// True when the owner turned `connection` on for teammates here.
    #[must_use]
    pub fn is_on(&self, connection: ConnectionId) -> bool {
        self.on.contains(&connection)
    }

    /// The connections turned on, for `egress grants`.
    #[must_use]
    pub fn connections(&self) -> Vec<ConnectionId> {
        self.on.iter().copied().collect()
    }

    /// The file is there but did not read: nothing is on until it is fixed.
    #[must_use]
    pub const fn unreadable(&self) -> bool {
        self.unreadable
    }
}

/// Turns the switch of `connection` on or off, holding `grants.json.lock`. `false` when it
/// already was.
///
/// # Errors
///
/// The file does not read (it is never clobbered), or the disk refused.
pub fn set(dir: &Path, connection: ConnectionId, on: bool) -> Result<bool, WriteError> {
    locked(dir, GRANTS_FILE, || set_unlocked(dir, connection, on))
}

fn set_unlocked(dir: &Path, connection: ConnectionId, on: bool) -> Result<bool, WriteError> {
    let mut file = match read(dir) {
        Ok(found) => found.unwrap_or_default(),
        Err(()) => return Err(WriteError::Unreadable),
    };
    let held = file.connections.contains(&connection);
    match (on, held) {
        (true, false) => file.connections.push(connection),
        (false, true) => file.connections.retain(|id| *id != connection),
        _ => return Ok(false),
    }
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(|_| WriteError::Invalid)?;
    bytes.push(b'\n');
    seal::write(dir, GRANTS_FILE, &bytes)?;
    Ok(true)
}
