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

/// The mode for one connection's server that the person chose, or its definition ([`crate::asked`]).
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
        of(&self.file.modes, connection)
    }
}

/// The one of `modes` for `connection`.
#[must_use]
pub fn of(modes: &[Chosen], connection: ConnectionId) -> Mode {
    let mut its = modes.iter().filter(|each| each.connection == connection);
    its.next().map_or(Mode::None, |each| each.mode)
}

/// Keeps `connection`'s server to `mode`; [`Mode::None`] takes the choice back. `false` when it is so
/// already. `from` is what the person saw before: they were asked about less only for that one.
///
/// # Errors
///
/// [`WriteError::Changed`] when it is closer than `mode` by now, and not as the person saw it; else
/// [`WriteError`].
pub fn set_mode(
    dir: &Path,
    connection: ConnectionId,
    from: Mode,
    mode: Mode,
) -> Result<bool, WriteError> {
    let mut meanwhile = false;
    let written = change(dir, |file| {
        let now = of(&file.modes, connection);
        meanwhile = mode < now && now != from;
        if meanwhile || mode == now {
            return false;
        }
        file.modes.retain(|each| each.connection != connection);
        let its = (mode != Mode::None).then_some(Chosen { connection, mode });
        file.modes.extend(its);
        true
    })?;
    if meanwhile {
        return Err(WriteError::Changed);
    }
    Ok(written)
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
