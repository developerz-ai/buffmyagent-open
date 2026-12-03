//! Writing `local.json`: `buffmyagent local add|remove <connection|host>` and the no-TLS tick,
//! at the machine only. Why a person must do this here (contracts "Friction"): it stops a
//! compromised or mistaken control plane from pointing the helper at the person's router, NAS
//! or internal services, and only the person knows which private hosts they meant to expose.
//!
//! A file that does not read is never overwritten: the person fixes or removes it first.

use std::path::Path;
use std::str::FromStr;

use bma_types::ConnectionId;

use crate::marks::{File, LOCAL_FILE, read};
use crate::store::{WriteError, host_text, write_atomic};

/// One thing a person marks local: a connection by id, or an exact host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    /// A connection's UUID.
    Connection(ConnectionId),
    /// An exact host name or address, lower case. No pattern, no port.
    Host(String),
}

impl FromStr for Mark {
    type Err = WriteError;

    /// A UUID is a connection; anything else must be an exact host.
    fn from_str(text: &str) -> Result<Self, WriteError> {
        if let Ok(id) = ConnectionId::from_str(text) {
            return Ok(Self::Connection(id));
        }
        host_text(text).map(Self::Host).ok_or(WriteError::Invalid)
    }
}

fn load(dir: &Path) -> Result<File, WriteError> {
    match read(&dir.join(LOCAL_FILE)) {
        Ok(found) => Ok(found.unwrap_or_default()),
        Err(()) => Err(WriteError::Unreadable),
    }
}

fn save(dir: &Path, file: &File) -> Result<(), WriteError> {
    let mut bytes = serde_json::to_vec_pretty(file).map_err(|_| WriteError::Invalid)?;
    bytes.push(b'\n');
    write_atomic(dir, LOCAL_FILE, &bytes)?;
    Ok(())
}

/// Adds `mark`. `false` when it was already there (nothing is written).
///
/// # Errors
///
/// The file does not read, or the disk refused.
pub fn add(dir: &Path, mark: &Mark) -> Result<bool, WriteError> {
    let mut file = load(dir)?;
    let added = match mark {
        Mark::Connection(id) if !file.connections.contains(id) => {
            file.connections.push(*id);
            true
        }
        Mark::Host(host) if !file.hosts.contains(host) => {
            file.hosts.push(host.clone());
            true
        }
        _ => false,
    };
    if added {
        save(dir, &file)?;
    }
    Ok(added)
}

/// Removes `mark`, and a connection's no-TLS tick with it. `false` when it was not there.
///
/// # Errors
///
/// The file does not read, or the disk refused.
pub fn remove(dir: &Path, mark: &Mark) -> Result<bool, WriteError> {
    let mut file = load(dir)?;
    let before = file.connections.len() + file.hosts.len() + file.no_tls.len();
    match mark {
        Mark::Connection(id) => {
            file.connections.retain(|held| held != id);
            file.no_tls.retain(|held| held != id);
        }
        Mark::Host(host) => file.hosts.retain(|held| held != host),
    }
    let removed = before != file.connections.len() + file.hosts.len() + file.no_tls.len();
    if removed {
        save(dir, &file)?;
    }
    Ok(removed)
}

/// Sets or clears the "no TLS on my network" tick of a connection already marked local.
///
/// # Errors
///
/// [`WriteError::Invalid`] when the connection is not marked local; the file does not read, or
/// the disk refused.
pub fn set_no_tls(dir: &Path, connection: ConnectionId, on: bool) -> Result<bool, WriteError> {
    let mut file = load(dir)?;
    if on && !file.connections.contains(&connection) {
        return Err(WriteError::Invalid);
    }
    let held = file.no_tls.contains(&connection);
    match (on, held) {
        (true, false) => file.no_tls.push(connection),
        (false, true) => file.no_tls.retain(|id| *id != connection),
        _ => return Ok(false),
    }
    save(dir, &file)?;
    Ok(true)
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
