//! `buffmyagent stdio reach mode`: how close the server of one connection is kept, on top of what is
//! closed to every one (`105/12`), and who asked for that. To keep it closer is free. To loosen it is asked on the terminal,
//! like everything that widens (`cmd::confirm`).

use bma_mcphost::asked;
use bma_mcphost::local::{Chosen, Local};
use bma_mcphost::mode::{CONTAINER, never, of};
use bma_sandbox::{Exception, Mode, Why};
use bma_types::ConnectionId;

use crate::Env;
use crate::cmd::common::layout;

/// What the person reads once a server is allowed less than before.
pub(crate) const STOPPED: &str =
    "if that server runs now, it is stopped within a few seconds. Its next call starts it that way";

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
fn in_the_way(settings: &Local, connection: ConnectionId, mode: Mode) -> Option<String> {
    let pins = settings.pins().iter();
    let its = pins.filter(|pin| pin.connection == connection);
    let causes: Vec<_> = its
        .map(|pin| never(pin.runner, pin.install_scripts, mode))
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
    let exceptions = settings.exceptions(connection);
    let socket = exceptions
        .iter()
        .any(|each| matches!(each, Exception::Socket(_) | Exception::OwnSockets));
    let every = socket && !bma_sandbox::sockets_one_by_one();
    let why = bma_sandbox::here().err();
    why.or(every.then_some(Why::EverySocket))
        .map(|why| why.to_string())
}

/// The modes the definitions of the servers of `slug` ask for, as the last call of each said.
#[must_use]
pub fn asked(env: &Env, slug: &str) -> Vec<Chosen> {
    let dirs = layout(env).dirs(slug);
    dirs.map(|dirs| asked::read(&dirs.state))
        .unwrap_or_default()
}

/// Who wants a server kept that close, and what the other side asked for.
fn who(chosen: Mode, asks: Mode) -> String {
    match (chosen, asks) {
        _ if chosen == asks => "you chose it and its definition asks for it".to_owned(),
        (_, Mode::None) => "you chose it".to_owned(),
        (Mode::None, _) => "its definition asks for it".to_owned(),
        _ if chosen > asks => format!("you chose it, its definition asks for {}", asks.name()),
        _ => format!("its definition asks for it, you chose {}", chosen.name()),
    }
}

/// How close `connection`'s server is kept, and by whom; `None` for one in no mode.
pub(crate) fn line(settings: &Local, asked: &[Chosen], connection: ConnectionId) -> Option<String> {
    let (chosen, asks) = (settings.mode(connection), of(asked, connection));
    let mode = chosen.max(asks);
    if mode == Mode::None {
        return None;
    }
    let (name, who) = (mode.name(), who(chosen, asks));
    Some(match in_the_way(settings, connection, mode) {
        Some(why) => format!("{connection} DOES NOT START in the mode {name}, {who}: {why}"),
        None => format!(
            "{connection} is kept to the mode {name}, {who}: but for its exceptions it {}",
            may(mode)
        ),
    })
}

/// One line for each server that is kept to a mode: those the person chose one for, and those approved
/// here whose definition asks for one.
#[must_use]
pub fn lines(settings: &Local, asked: &[Chosen]) -> Vec<String> {
    let mut connections: Vec<ConnectionId> = Vec::new();
    let approved = |each: &&Chosen| {
        let mut pins = settings.pins().iter();
        pins.any(|pin| pin.connection == each.connection)
    };
    let modes = settings.modes().iter();
    for each in modes.chain(asked.iter().filter(approved)) {
        if !connections.contains(&each.connection) {
            connections.push(each.connection);
        }
    }
    let lines = connections.into_iter();
    lines
        .filter_map(|connection| line(settings, asked, connection))
        .collect()
}
