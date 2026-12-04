//! Writing `local.json`: `buffmyagent local add|remove <connection> [--host <host>]...` and the
//! no-TLS tick, at the machine only. Why a person must do this here (contracts "Friction"): it
//! stops a compromised or mistaken control plane from pointing the helper at the person's router,
//! NAS or internal services, and only the person knows which private hosts they meant to expose.
//! So a mark names its exact hosts: a connection marked with none reaches no private address.
//!
//! A file that does not read is never overwritten: the person fixes or removes it first. Each
//! edit holds `local.json.lock`, so two commands at once never lose a change.

use std::path::Path;

use bma_types::ConnectionId;

use crate::marks::{Entry, File, LOCAL_FILE, read};
use crate::store::{WriteError, host_text, locked, write_atomic};

/// An exact host as a mark holds it: lower case, no pattern, no port, no path. A `:` is kept
/// only in an IPv6 address: `127.0.0.1:5432` would be saved and never match a dial.
///
/// # Errors
///
/// [`WriteError::Invalid`] for anything else (a URL, `*.example.com`, a space, a port).
pub fn host(text: &str) -> Result<String, WriteError> {
    let host = host_text(text).ok_or(WriteError::Invalid)?;
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(WriteError::Invalid);
    }
    Ok(host)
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

fn checked(hosts: &[String]) -> Result<Vec<String>, WriteError> {
    hosts.iter().map(|text| host(text)).collect()
}

/// Marks `connection` local, with `hosts` added to its exact hosts. `false` when the connection
/// and every host were already there (nothing is written).
///
/// # Errors
///
/// [`WriteError::Invalid`] for a host that is not exact; the file does not read, or the disk
/// refused.
pub fn add(dir: &Path, connection: ConnectionId, hosts: &[String]) -> Result<bool, WriteError> {
    locked(dir, LOCAL_FILE, || add_unlocked(dir, connection, hosts))
}

fn add_unlocked(
    dir: &Path,
    connection: ConnectionId,
    hosts: &[String],
) -> Result<bool, WriteError> {
    let hosts = checked(hosts)?;
    let mut file = load(dir)?;
    let mut changed = false;
    let at = match file.connections.iter().position(|e| e.id == connection) {
        Some(at) => at,
        None => {
            file.connections.push(Entry {
                id: connection,
                hosts: Vec::new(),
            });
            changed = true;
            file.connections.len() - 1
        }
    };
    if let Some(entry) = file.connections.get_mut(at) {
        for host in hosts {
            if !entry.hosts.contains(&host) {
                entry.hosts.push(host);
                changed = true;
            }
        }
    }
    if changed {
        save(dir, &file)?;
    }
    Ok(changed)
}

/// Removes `hosts` from `connection`'s mark, or, with no hosts, the whole mark and its no-TLS
/// tick. `false` when there was nothing to remove.
///
/// # Errors
///
/// [`WriteError::Invalid`] for a host that is not exact; the file does not read, or the disk
/// refused.
pub fn remove(dir: &Path, connection: ConnectionId, hosts: &[String]) -> Result<bool, WriteError> {
    locked(dir, LOCAL_FILE, || remove_unlocked(dir, connection, hosts))
}

fn remove_unlocked(
    dir: &Path,
    connection: ConnectionId,
    hosts: &[String],
) -> Result<bool, WriteError> {
    let hosts = checked(hosts)?;
    let mut file = load(dir)?;
    let count = |file: &File| {
        file.no_tls.len()
            + file
                .connections
                .iter()
                .map(|e| 1 + e.hosts.len())
                .sum::<usize>()
    };
    let before = count(&file);
    if hosts.is_empty() {
        file.connections.retain(|entry| entry.id != connection);
        file.no_tls.retain(|held| *held != connection);
    } else if let Some(entry) = file.connections.iter_mut().find(|e| e.id == connection) {
        entry.hosts.retain(|held| !hosts.contains(held));
    }
    let removed = before != count(&file);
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
    locked(dir, LOCAL_FILE, || set_no_tls_unlocked(dir, connection, on))
}

fn set_no_tls_unlocked(dir: &Path, connection: ConnectionId, on: bool) -> Result<bool, WriteError> {
    let mut file = load(dir)?;
    if on && !file.connections.iter().any(|entry| entry.id == connection) {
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
