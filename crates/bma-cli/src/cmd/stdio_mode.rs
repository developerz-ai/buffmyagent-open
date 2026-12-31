//! `buffmyagent stdio reach mode`: how close the server of one connection is kept, on top of what is
//! closed to every one (`105/12`), and who asked for that. To keep it closer is free. To loosen it is asked on the terminal,
//! like everything that widens (`cmd::confirm`).

use std::path::Path;

use bma_mcphost::asked;
use bma_mcphost::local::{Chosen, Local};
use bma_mcphost::mode::{CONTAINER, never, of};
use bma_sandbox::{Exception, Mode, Open, Why};
use bma_types::ConnectionId;

use crate::Env;
use crate::cmd::common::layout;
use crate::cmd::stdio_stands::{AGREE, Here};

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

/// How close the server of `connection` is kept: as the person chose or its definition asks for,
/// whichever is closer.
pub(crate) fn kept(settings: &Local, asked: &[Chosen], connection: ConnectionId) -> Mode {
    settings.mode(connection).max(of(asked, connection))
}

/// Why the server does not start in this mode, here or anywhere.
fn in_the_way(
    here: &Here,
    settings: &Local,
    connection: ConnectionId,
    mode: Mode,
) -> Option<String> {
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
    let opened = |place: &Path| {
        let mut paths = exceptions.iter().filter_map(Exception::path);
        paths.any(|path| place.starts_with(path))
    };
    let agreed = |open: &Vec<Open>| open.iter().all(|each| settings.agreed().contains(each));
    let every_socket = || (socket && !here.one_by_one).then(|| Why::EverySocket.to_string());
    match &here.holds {
        // An exception reads the linked folder, so that is no longer in the way; a socket the kernel
        // cannot open one by one still is.
        Err(Why::Unread {
            folder,
            link: Some(_),
            ..
        }) if opened(folder) => every_socket(),
        Err(why) => Some(why.to_string()),
        Ok(open) if !agreed(open) => Some(AGREE.to_owned()),
        Ok(_) => every_socket(),
    }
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
pub(crate) fn line(
    here: &Here,
    settings: &Local,
    asked: &[Chosen],
    connection: ConnectionId,
) -> Option<String> {
    let (chosen, asks) = (settings.mode(connection), of(asked, connection));
    let mode = kept(settings, asked, connection);
    if mode == Mode::None {
        return None;
    }
    let (name, who) = (mode.name(), who(chosen, asks));
    Some(match in_the_way(here, settings, connection, mode) {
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
pub fn lines(here: &Here, settings: &Local, asked: &[Chosen]) -> Vec<String> {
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
        .filter_map(|connection| line(here, settings, asked, connection))
        .collect()
}

#[cfg(test)]
mod tests {
    use bma_mcphost::local;

    use super::*;

    /// What is said is what this command saw, for every server, whatever this machine is.
    #[test]
    fn a_server_is_said_to_start_only_where_this_machine_lets_it() {
        let dir = tempfile::tempdir().unwrap();
        let key = bma_approval::sealed::MacKey::new([5; 32]);
        bma_approval::file_keys::install(dir.path(), std::sync::Arc::new(key));
        for at in 0..2 {
            let connection = format!("0192f0c0-3333-7000-8000-{at:012}").parse().unwrap();
            local::set_mode(dir.path(), connection, Mode::None, Mode::Fs).unwrap();
        }
        let said = |holds: &Result<Vec<Open>, Why>| {
            let here = Here {
                system: holds.is_ok(),
                holds: holds.clone(),
                one_by_one: true,
            };
            let lines = lines(&here, &Local::load(dir.path()).unwrap(), &[]);
            assert_eq!(lines.len(), 2, "{lines:?}");
            lines
        };
        let all = |lines: Vec<String>, says: &str| {
            assert!(lines.iter().all(|line| line.contains(says)), "{lines:?}");
        };
        let partly = Ok(vec![Open::Signals]);
        all(said(&Ok(Vec::new())), "is kept to the mode fs");
        all(said(&partly), "DOES NOT START in the mode fs");
        all(said(&partly), AGREE);
        all(said(&Err(Why::Kernel)), "DOES NOT START in the mode fs");
        local::agree(dir.path(), &[Open::Signals], true).unwrap();
        all(said(&partly), "is kept to the mode fs");
        // Who agreed to servers without the rules agreed to none in a mode.
        all(said(&Err(Why::Kernel)), "DOES NOT START in the mode fs");
    }

    /// A read exception for the linked folder clears that error, but an `--own-sockets` exception the
    /// kernel cannot honour one by one is still in the way: the socket check is not skipped. An
    /// exception names a Unix path.
    #[cfg(unix)]
    #[test]
    fn an_opened_linked_folder_does_not_skip_the_socket_check() {
        let dir = tempfile::tempdir().unwrap();
        let key = bma_approval::sealed::MacKey::new([5; 32]);
        bma_approval::file_keys::install(dir.path(), std::sync::Arc::new(key));
        let connection: ConnectionId = "0192f0c0-3333-7000-8000-000000000000".parse().unwrap();
        // The real path: the folder for temporary files is reached through a link on macOS.
        let folder = dir.path().canonicalize().unwrap().join("linked");
        for what in [Exception::Read(folder.clone()), Exception::OwnSockets] {
            local::allow(dir.path(), local::Allowed::new(connection, what)).unwrap();
        }
        let settings = Local::load(dir.path()).unwrap();
        let unread = |one_by_one| Here {
            system: false,
            holds: Err(Why::Unread {
                folder: folder.clone(),
                link: Some(folder.join("key")),
                full: false,
            }),
            one_by_one,
        };
        // Where single sockets can be closed, the opened folder is all that was in the way.
        assert_eq!(
            in_the_way(&unread(true), &settings, connection, Mode::Fs),
            None
        );
        // Where they cannot, the own-sockets exception opens every socket: it does not start.
        assert_eq!(
            in_the_way(&unread(false), &settings, connection, Mode::Fs),
            Some(Why::EverySocket.to_string())
        );
    }
}
