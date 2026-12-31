//! `buffmyagent stdio reach mode`: how close the server of one connection is kept, on top of what is
//! closed to every one (`105/12`). To keep it closer is free. To loosen it is asked on the terminal,
//! like everything that widens (`cmd::confirm`).

use bma_mcphost::local::{Chosen, Local};
use bma_mcphost::mode::{CONTAINER, never};
use bma_sandbox::{Exception, Mode, Why};
use bma_types::ConnectionId;

/// What a server in `mode` can do, after "it".
fn may(mode: Mode) -> &'static str {
    match mode {
        Mode::None => {
            "may read and write the visible folders of your home, and reaches the network"
        }
        Mode::Fs => {
            "reads the system and the folders with programs, writes in its own folders, and reaches the network"
        }
        Mode::FsNonet => {
            "reads the system and the folders with programs, writes in its own folders, and has no network"
        }
    }
}

/// The question before `connection`'s server is kept less close than the person chose; `None` when
/// `to` is as close as that or closer.
pub(crate) fn question(
    org: &str,
    settings: &Local,
    connection: ConnectionId,
    to: Mode,
) -> Option<Vec<String>> {
    let from = settings.mode(connection);
    (to < from).then(|| {
        vec![
            format!(
                "{org}: the server of connection {connection} is kept less close, {} instead of {}",
                to.name(),
                from.name()
            ),
            format!("  it {}", may(to)),
        ]
    })
}

/// Why the server does not start in this mode, here or anywhere.
fn in_the_way(settings: &Local, chosen: &Chosen) -> Option<String> {
    let pins = settings.pins().iter();
    let its = pins.filter(|pin| pin.connection == chosen.connection);
    let causes: Vec<_> = its
        .map(|pin| never(pin.runner, pin.install_scripts, chosen.mode))
        .collect();
    // One of several approved here may start all the same.
    if let Some(Some(cause)) = causes.first()
        && causes.iter().all(Option::is_some)
    {
        let why = if *cause == CONTAINER {
            "it runs in a container, which Docker holds and not the helper"
        } else {
            "its package runs scripts while it is installed, and they need the network"
        };
        return Some(why.to_owned());
    }
    let exceptions = settings.exceptions(chosen.connection);
    let socket = exceptions
        .iter()
        .any(|each| matches!(each, Exception::Socket(_) | Exception::OwnSockets));
    let every = socket && !bma_sandbox::sockets_one_by_one();
    let why = bma_sandbox::here().err();
    why.or(every.then_some(Why::EverySocket))
        .map(|why| why.to_string())
}

/// What the person reads of a mode they chose.
pub(crate) fn line(settings: &Local, chosen: &Chosen) -> String {
    let (connection, mode) = (chosen.connection, chosen.mode);
    match in_the_way(settings, chosen) {
        Some(why) => format!(
            "{connection} DOES NOT START in the mode {}: {why}",
            mode.name()
        ),
        None => format!(
            "{connection} is kept to the mode {}: but for its exceptions it {}",
            mode.name(),
            may(mode)
        ),
    }
}

/// The modes the person chose, one line each.
#[must_use]
pub fn lines(settings: &Local) -> Vec<String> {
    let modes = settings.modes().iter();
    modes.map(|chosen| line(settings, chosen)).collect()
}
