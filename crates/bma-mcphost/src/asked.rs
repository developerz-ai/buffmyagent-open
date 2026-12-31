//! The modes the definitions of the servers ask for, as the last message for each said. A definition
//! lives in the cloud, and the person reads at this machine who keeps a server how close
//! (`buffmyagent stdio reach`). Only that: a start takes the mode from its own message.
//!
//! `mcp/asked.json` in the enrolment's state directory, in the form of the modes the person chose.
//! Kept are those of connections the person approved a pin for, [`MOST`] of them: a caller that names
//! others leaves nothing here.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bma_sandbox::Mode;
use bma_types::ConnectionId;

use crate::local::Local;
use crate::mode::{Chosen, of};

/// The most connections noted; the one noted longest ago goes first.
pub const MOST: usize = 256;

/// The notes of one enrolment.
pub struct Asked {
    path: PathBuf,
    noted: Mutex<Vec<Chosen>>,
}

fn path(state: &Path) -> PathBuf {
    state.join("mcp").join("asked.json")
}

/// What the definitions of the enrolment with the state directory `state` ask for. Those that ask for
/// no mode are not in it, nor is one that was never called.
#[must_use]
pub fn read(state: &Path) -> Vec<Chosen> {
    let bytes = std::fs::read(path(state)).unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn approved(local: &Local, connection: ConnectionId) -> bool {
    let mut pins = local.pins().iter();
    pins.any(|pin| pin.connection == connection)
}

impl Asked {
    /// Those of the enrolment with the state directory `state`.
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            path: path(state),
            noted: Mutex::new(read(state)),
        }
    }

    /// The definition of `connection`'s server asks for `mode`. No call waits for this to be kept: a
    /// disk that refuses is told in the log.
    pub fn note(&self, local: &Local, connection: ConnectionId, mode: Mode) {
        if !approved(local, connection) {
            return;
        }
        let Ok(mut noted) = self.noted.lock() else {
            return;
        };
        if of(&noted, connection) == mode {
            return;
        }
        // One pass over the pins, not one for every note: the connections the person approves.
        let pinned: std::collections::HashSet<ConnectionId> =
            local.pins().iter().map(|pin| pin.connection).collect();
        let mut next: Vec<Chosen> = noted
            .iter()
            .filter(|each| each.connection != connection && pinned.contains(&each.connection))
            .copied()
            .collect();
        next.extend((mode != Mode::None).then_some(Chosen { connection, mode }));
        let over = next.len().saturating_sub(MOST);
        next.drain(..over);
        // Only once it is on disk is it in memory: a write that failed is tried by the next call,
        // and `status` is never shown a mode that was not saved.
        match self.write(&next) {
            Ok(()) => *noted = next,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "the mode a server was asked to be kept to was not noted");
            }
        }
    }

    fn write(&self, all: &[Chosen]) -> std::io::Result<()> {
        if let Some(folder) = self.path.parent() {
            crate::command::private_dir(folder)
                .map_err(|code| std::io::Error::other(code.to_string()))?;
        }
        let new = self.path.with_extension("json.tmp");
        std::fs::write(&new, serde_json::to_vec(all)?)?;
        std::fs::rename(&new, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::Approval;
    use crate::pin::Runner;

    #[test]
    fn only_approved_connections_are_noted_and_only_so_many() {
        let dir = tempfile::tempdir().unwrap();
        let connection = |at: usize| -> ConnectionId {
            format!("0192f0c0-5555-7000-8000-{at:012x}")
                .parse()
                .unwrap()
        };
        let mut local = Local::default();
        let pin = |at| Approval::new(connection(at), Runner::Binary, "/opt/server", "1.0.0", "x");
        local.file.pins = (0..MOST + 10).map(pin).collect();
        let asked = Asked::new(dir.path());
        asked.note(&local, connection(MOST + 50), Mode::Fs);
        assert!(read(dir.path()).is_empty());
        for at in 0..MOST + 10 {
            asked.note(&local, connection(at), Mode::Fs);
        }
        let kept = read(dir.path());
        assert_eq!(kept.len(), MOST);
        assert_eq!(kept.last().unwrap().connection, connection(MOST + 9));
        // One that is approved no more goes with the next note.
        local.file.pins.truncate(MOST);
        asked.note(&local, connection(MOST - 1), Mode::FsNonet);
        assert_eq!(read(dir.path()).len(), MOST - 10);
        // Another helper process of the same enrolment goes on from there.
        let next = Asked::new(dir.path());
        next.note(&local, connection(MOST - 1), Mode::None);
        assert_eq!(read(dir.path()).len(), MOST - 11);
    }

    /// A write that fails changes neither the disk nor memory, so `status` never shows an unsaved mode
    /// and the next call tries the write again rather than skip it as already done.
    #[test]
    fn a_mode_reaches_memory_only_once_it_is_written() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the note's folder would be: every write fails on it.
        std::fs::write(dir.path().join("mcp"), b"x").unwrap();
        let connection: ConnectionId = "0192f0c0-5555-7000-8000-000000000000".parse().unwrap();
        let mut local = Local::default();
        local.file.pins = vec![Approval::new(
            connection,
            Runner::Binary,
            "/opt/server",
            "1.0.0",
            "x",
        )];
        let asked = Asked::new(dir.path());
        asked.note(&local, connection, Mode::Fs);
        assert!(
            read(dir.path()).is_empty(),
            "a failed write left bytes on disk"
        );
        assert_eq!(
            of(&asked.noted.lock().unwrap(), connection),
            Mode::None,
            "a failed write changed memory"
        );
        std::fs::remove_file(dir.path().join("mcp")).unwrap();
        asked.note(&local, connection, Mode::Fs);
        assert_eq!(of(&read(dir.path()), connection), Mode::Fs);
    }
}
