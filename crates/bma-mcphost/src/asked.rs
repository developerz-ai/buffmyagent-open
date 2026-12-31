//! The modes the definitions of the servers ask for, as the last message for each said. A definition
//! lives in the cloud, and the person reads at this machine who keeps a server how close
//! (`buffmyagent stdio reach`). Only that: a start takes the mode from its own message.
//!
//! `mcp/asked.json` in the enrolment's state directory, in the form of the modes the person chose.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use bma_sandbox::Mode;
use bma_types::ConnectionId;

use crate::mode::{Chosen, of};

/// The notes of one enrolment.
pub struct Asked {
    path: PathBuf,
    one: Mutex<()>,
}

fn path(state: &Path) -> PathBuf {
    state.join("mcp").join("asked.json")
}

fn kept(path: &Path) -> Vec<Chosen> {
    let bytes = std::fs::read(path).unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// What the definitions of the enrolment with the state directory `state` ask for. Those that ask for
/// no mode are not in it, nor is one that was never called.
#[must_use]
pub fn read(state: &Path) -> Vec<Chosen> {
    kept(&path(state))
}

impl Asked {
    /// Those of the enrolment with the state directory `state`.
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            path: path(state),
            one: Mutex::new(()),
        }
    }

    /// The definition of `connection`'s server asks for `mode`. No call waits for this to be kept: a
    /// disk that refuses is told in the log.
    pub fn note(&self, connection: ConnectionId, mode: Mode) {
        let Ok(_one) = self.one.lock() else { return };
        let mut all = kept(&self.path);
        if of(&all, connection) == mode {
            return;
        }
        all.retain(|each| each.connection != connection);
        all.extend((mode != Mode::None).then_some(Chosen { connection, mode }));
        if let Err(error) = self.write(&all) {
            tracing::warn!(kind = ?error.kind(), "the mode a server was asked to be kept to was not noted");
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
