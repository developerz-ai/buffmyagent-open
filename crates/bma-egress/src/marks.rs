//! [`LocalMarks`]: `local.json` in an enrolment's directory, the connections and hosts a person
//! marked local at this machine. A marked connection runs on the executor whose broker may dial a
//! loopback or private address (`Profile::Helper { local_marked: true }`), and only when its
//! sealed binding allows private addresses too: the cloud can set neither half.
//!
//! | File | Read as |
//! |---|---|
//! | missing | nothing marked |
//! | `{ "connections": [uuid], "hosts": [host] }`, no other field | those marks |
//! | anything else: not JSON, an unknown field, a bad id, unreadable | nothing marked, and [`Loaded::Unreadable`] for `doctor` |
//!
//! Fail closed: a file that cannot be read never marks anything.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use bma_types::ConnectionId;
use serde::Deserialize;

/// The file name inside the enrolment's directory.
pub const LOCAL_FILE: &str = "local.json";

/// The largest `local.json` read. A file past it is unreadable.
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    connections: Vec<ConnectionId>,
    #[serde(default)]
    hosts: Vec<String>,
}

/// What reading `local.json` found, for `doctor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loaded {
    /// No file: nothing is marked.
    Missing,
    /// Read and valid.
    Ok,
    /// The file is there but was not read: nothing is marked until it is fixed.
    Unreadable,
}

/// The local marks of one enrolment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMarks {
    connections: BTreeSet<ConnectionId>,
    hosts: BTreeSet<String>,
    loaded: Loaded,
}

impl Default for LocalMarks {
    fn default() -> Self {
        Self {
            connections: BTreeSet::new(),
            hosts: BTreeSet::new(),
            loaded: Loaded::Missing,
        }
    }
}

impl LocalMarks {
    /// Reads `local.json` in `enrolment_dir`. Never fails: see the module table.
    #[must_use]
    pub fn load(enrolment_dir: &Path) -> Self {
        match read(&enrolment_dir.join(LOCAL_FILE)) {
            Ok(None) => Self::default(),
            Ok(Some(file)) => Self {
                connections: file.connections.into_iter().collect(),
                hosts: file
                    .hosts
                    .into_iter()
                    .map(|host| host.to_ascii_lowercase())
                    .collect(),
                loaded: Loaded::Ok,
            },
            Err(()) => Self {
                loaded: Loaded::Unreadable,
                ..Self::default()
            },
        }
    }

    /// True when the person marked `connection` local at this machine.
    #[must_use]
    pub fn is_marked(&self, connection: ConnectionId) -> bool {
        self.connections.contains(&connection)
    }

    /// True when the person marked `host` local (slice 18 reads it for its grants).
    #[must_use]
    pub fn is_marked_host(&self, host: &str) -> bool {
        self.hosts.contains(&host.to_ascii_lowercase())
    }

    /// How the file read, for `doctor`.
    #[must_use]
    pub const fn loaded(&self) -> Loaded {
        self.loaded
    }

    /// Marked connections, for `status` (a count, never sent to the cloud as content).
    #[must_use]
    pub fn count(&self) -> usize {
        self.connections.len()
    }
}

fn read(path: &Path) -> Result<Option<File>, ()> {
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() || meta.len() > MAX_BYTES => return Err(()),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    let bytes = std::fs::read(path).map_err(|_| ())?;
    // An object only: serde would also read a struct from an array of its fields.
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    let file: File = serde_json::from_value(value).map_err(|_| ())?;
    let host_ok = |host: &String| {
        (1..=253).contains(&host.len())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    };
    if !file.hosts.iter().all(host_ok) {
        return Err(());
    }
    Ok(Some(file))
}

#[cfg(test)]
#[path = "marks_tests.rs"]
mod tests;
