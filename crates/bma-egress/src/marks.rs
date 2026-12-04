//! [`LocalMarks`]: `local.json` in an enrolment's directory, the connections a person marked
//! local at this machine and, for each, the exact hosts it may reach on the person's network. A
//! call runs on the executor whose broker may dial a loopback or private address
//! (`Profile::Helper { local_marked: true }`) only when [`LocalMarks::admits_private`] holds for
//! it, and the broker still needs the sealed binding's `allow_private`: the cloud can set neither.
//!
//! | File | Read as |
//! |---|---|
//! | missing | nothing marked |
//! | `{ "connections": [{ "id": uuid, "hosts": [host] }], "no_tls": [uuid] }`, no other field | those marks |
//! | anything else: unsealed, tampered or rolled back ([`crate::seal`]), not JSON, an unknown field, a bad id or host, an id twice, unreadable | nothing marked, and [`Loaded::Unreadable`] for `doctor` |
//!
//! A mark with no hosts admits no private address: the person names each host with `local add
//! <connection> --host <host>`. Nothing the cloud sends widens a mark: hosts are compared exactly,
//! never as patterns, and the connection row's hosts must all be marked too.
//!
//! Fail closed: a file that cannot be read never marks anything. `no_tls` is the person's "no
//! TLS on my network" tick per connection (`105/07`), kept for a marked connection only; the SQL
//! executor does not read it yet (see `bma-dbbridge`'s `target`). [`crate::local`] writes the
//! file; nothing else does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::seal::{self, Read};
use crate::store::host_text;

/// The file name inside the enrolment's directory.
pub const LOCAL_FILE: &str = "local.json";

/// The largest `local.json` read. A file past it is unreadable.
const MAX_BYTES: u64 = 256 * 1024;

/// One marked connection, as read and as written.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) id: ConnectionId,
    #[serde(default)]
    pub(crate) hosts: Vec<String>,
}

/// The file's shape, as read and as written.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    #[serde(default)]
    pub(crate) connections: Vec<Entry>,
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

/// One row of `local list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marked {
    /// The connection.
    pub connection: ConnectionId,
    /// Its exact hosts; empty: no private address is admitted for it.
    pub hosts: Vec<String>,
    /// The "no TLS on my network" tick.
    pub no_tls: bool,
}

/// The local marks of one enrolment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMarks {
    connections: BTreeMap<ConnectionId, BTreeSet<String>>,
    no_tls: BTreeSet<ConnectionId>,
    loaded: Loaded,
}

impl Default for LocalMarks {
    fn default() -> Self {
        Self {
            connections: BTreeMap::new(),
            no_tls: BTreeSet::new(),
            loaded: Loaded::Missing,
        }
    }
}

impl LocalMarks {
    /// Reads `local.json` in `enrolment_dir`. Never fails: see the module table.
    #[must_use]
    pub fn load(enrolment_dir: &Path) -> Self {
        match read(enrolment_dir) {
            Ok(None) => Self::default(),
            Ok(Some(file)) => Self {
                connections: file
                    .connections
                    .into_iter()
                    .map(|entry| (entry.id, entry.hosts.into_iter().collect()))
                    .collect(),
                no_tls: file.no_tls.into_iter().collect(),
                loaded: Loaded::Ok,
            },
            Err(()) => Self {
                loaded: Loaded::Unreadable,
                ..Self::default()
            },
        }
    }

    /// True when the person marked `connection` local at this machine (with or without hosts).
    #[must_use]
    pub fn is_marked(&self, connection: ConnectionId) -> bool {
        self.connections.contains_key(&connection)
    }

    /// True when `connection` is marked with at least one host: only then may a capability be
    /// lent the executor that dials private addresses for it (`Host::executor`), and it checks
    /// each request with [`LocalMarks::admits_private`] before it dials.
    #[must_use]
    pub fn lends_local(&self, connection: ConnectionId) -> bool {
        self.connections
            .get(&connection)
            .is_some_and(|hosts| !hosts.is_empty())
    }

    /// True when the person named `host` for `connection` (exact, case-insensitive).
    #[must_use]
    pub fn is_marked_host(&self, connection: ConnectionId, host: &str) -> bool {
        let Some(host) = host_text(host) else {
            return false;
        };
        self.connections
            .get(&connection)
            .is_some_and(|hosts| hosts.contains(&host))
    }

    /// True when a call of `connection` dialing `dial_host`, on a row naming `row_hosts`, may
    /// reach a loopback or private address: the connection is marked, `dial_host` is one of its
    /// hosts, and the row names at least one host, all of them marked. The resolver refuses a row
    /// whose hosts differ from the sealed binding's, so the sealed binding (and every redirect it
    /// admits) stays inside the person's hosts too.
    #[must_use]
    pub fn admits_private(
        &self,
        connection: ConnectionId,
        dial_host: &str,
        row_hosts: &[String],
    ) -> bool {
        !row_hosts.is_empty()
            && self.is_marked_host(connection, dial_host)
            && row_hosts
                .iter()
                .all(|host| self.is_marked_host(connection, host))
    }

    /// True when the person ticked "no TLS on my network" for `connection` and marked it local.
    #[must_use]
    pub fn no_tls(&self, connection: ConnectionId) -> bool {
        self.is_marked(connection) && self.no_tls.contains(&connection)
    }

    /// Every mark, for `local list`.
    #[must_use]
    pub fn entries(&self) -> Vec<Marked> {
        self.connections
            .iter()
            .map(|(connection, hosts)| Marked {
                connection: *connection,
                hosts: hosts.iter().cloned().collect(),
                no_tls: self.no_tls.contains(connection),
            })
            .collect()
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

/// Reads and checks the file of the enrolment in `dir`: `Ok(None)` when missing, `Err(())` for
/// anything in the table's last row. Hosts come back lower case.
pub(crate) fn read(dir: &Path) -> Result<Option<File>, ()> {
    let bytes = match seal::read(dir, LOCAL_FILE, MAX_BYTES) {
        Read::Missing => return Ok(None),
        Read::Body(bytes) => bytes,
        Read::Tampered => return Err(()),
    };
    // An object only: serde would also read a struct from an array of its fields.
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    let mut file: File = serde_json::from_value(value).map_err(|_| ())?;
    let mut seen = BTreeSet::new();
    for entry in &mut file.connections {
        if !seen.insert(entry.id) {
            return Err(());
        }
        let hosts: Option<Vec<String>> = entry.hosts.iter().map(|host| host_text(host)).collect();
        entry.hosts = hosts.ok_or(())?;
    }
    Ok(Some(file))
}

#[cfg(test)]
#[path = "marks_tests.rs"]
mod tests;
