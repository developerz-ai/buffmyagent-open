//! How close the server of a connection is kept ([`Mode`], `105/12`). Its definition may ask for a
//! mode, and the person may choose one at this machine, which `stdio.json` keeps ([`Chosen`]). The
//! closer of the two counts: a definition that is changed later loosens nothing the person chose.

use std::path::Path;

use bma_sandbox::Mode;
use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::local::{Local, WriteError};
use crate::local_write::change;
use crate::pin::Runner;

/// The cause of a refusal for a `docker` server in a mode: the rules hold programs of this machine,
/// and its container is Docker's.
pub const CONTAINER: &str = "mode_container";
/// The cause for one without a network whose package runs scripts while it is installed: `npm` and
/// `uv` download and run them in one command, which needs the network.
pub const INSTALL_SCRIPTS: &str = "mode_install_scripts";

/// The mode the person chose for one connection's server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Chosen {
    /// The connection.
    pub connection: ConnectionId,
    /// Never [`Mode::None`]: that is no choice, and is not kept.
    pub mode: Mode,
}

impl Local {
    /// Every mode the person chose.
    #[must_use]
    pub fn modes(&self) -> &[Chosen] {
        &self.file.modes
    }

    /// The one they chose for `connection`'s server.
    #[must_use]
    pub fn mode(&self, connection: ConnectionId) -> Mode {
        let mut chosen = self.file.modes.iter();
        chosen
            .find(|chosen| chosen.connection == connection)
            .map_or(Mode::None, |chosen| chosen.mode)
    }
}

/// Keeps `connection`'s server to `mode` from its next call on; [`Mode::None`] takes the choice back.
/// `false` when it is so already.
///
/// # Errors
///
/// [`WriteError`].
pub fn set_mode(dir: &Path, connection: ConnectionId, mode: Mode) -> Result<bool, WriteError> {
    change(dir, |file| {
        let chosen = (mode != Mode::None).then_some(Chosen { connection, mode });
        let before = file.modes.clone();
        file.modes.retain(|each| each.connection != connection);
        file.modes.extend(chosen);
        file.modes != before
    })
}

/// Why no machine keeps a server of `runner` to `mode`; `install_scripts` when its package may run some.
#[must_use]
pub fn never(runner: Runner, install_scripts: bool, mode: Mode) -> Option<&'static str> {
    match (mode, runner) {
        (Mode::None, _) => None,
        (_, Runner::Docker) => Some(CONTAINER),
        (Mode::FsNonet, _) if install_scripts => Some(INSTALL_SCRIPTS),
        (Mode::Fs | Mode::FsNonet, _) => None,
    }
}
