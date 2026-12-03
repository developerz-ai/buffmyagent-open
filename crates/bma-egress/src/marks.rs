//! [`LocalMarks`]: `local.json` in an enrolment's directory, the connections and hosts a person
//! marked local at this machine. A marked connection runs on the executor whose broker may dial a
//! loopback or private address (`Profile::Helper { local_marked: true }`), and only when its
//! sealed binding allows private addresses too: the cloud can set neither half.
//!
//! | File | Read as |
//! |---|---|
//! | missing | nothing marked |
//! | `{ "connections": [uuid], "hosts": [host], "no_tls": [uuid] }`, no other field | those marks |
//! | anything else: not JSON, an unknown field, a bad id, unreadable | nothing marked, and [`Loaded::Unreadable`] for `doctor` |
//!
//! Fail closed: a file that cannot be read never marks anything. `no_tls` is the person's "no
//! TLS on my network" tick per connection (`105/07`): it counts only for a marked connection.
//! [`crate::local`] writes the file; nothing else does.

use std::collections::BTreeSet;
use std::path::Path;

use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::store::{host_text, read_bounded};

/// The file name inside the enrolment's directory.
pub const LOCAL_FILE: &str = "local.json";

/// The largest `local.json` read. A file past it is unreadable.
const MAX_BYTES: u64 = 256 * 1024;

/// The file's shape, as read and as written.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    #[serde(default)]
    pub(crate) connections: Vec<ConnectionId>,
    #[serde(default)]
    pub(crate) hosts: Vec<String>,
    #[serde(default)]
    pub(crate) no_tls: Vec<ConnectionId>,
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
    no_tls: BTreeSet<ConnectionId>,
    loaded: Loaded,
}

impl Default for LocalMarks {
    fn default() -> Self {
        Self {
            connections: BTreeSet::new(),
            hosts: BTreeSet::new(),
            no_tls: BTreeSet::new(),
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
                hosts: file.hosts.into_iter().collect(),
                no_tls: file.no_tls.into_iter().collect(),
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

    /// True when the person ticked "no TLS on my network" for `connection` and marked it local.
    #[must_use]
    pub fn no_tls(&self, connection: ConnectionId) -> bool {
        self.is_marked(connection) && self.no_tls.contains(&connection)
    }

    /// Every mark, for `local list`: connections, hosts, and the no-TLS ticks.
    #[must_use]
    pub fn entries(&self) -> (Vec<ConnectionId>, Vec<String>, Vec<ConnectionId>) {
        (
            self.connections.iter().copied().collect(),
            self.hosts.iter().cloned().collect(),
            self.no_tls.iter().copied().collect(),
        )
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

/// Reads and checks the file: `Ok(None)` when missing, `Err(())` for anything in the table's
/// last row. Hosts come back lower case.
pub(crate) fn read(path: &Path) -> Result<Option<File>, ()> {
    let Some(bytes) = read_bounded(path, MAX_BYTES)? else {
        return Ok(None);
    };
    // An object only: serde would also read a struct from an array of its fields.
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    let mut file: File = serde_json::from_value(value).map_err(|_| ())?;
    let hosts: Option<Vec<String>> = file.hosts.iter().map(|host| host_text(host)).collect();
    file.hosts = hosts.ok_or(())?;
    Ok(Some(file))
}

#[cfg(test)]
#[path = "marks_tests.rs"]
mod tests;
