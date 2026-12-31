//! `buffmyagent stdio reach`: what a local server cannot reach on this machine, what stays open,
//! and the exceptions its person made (`105/12`). Every sentence says what can happen, never which
//! kernel lacks what. Reading is free; an exception and an agreement are asked on the terminal like
//! everything that widens (`cmd::confirm`), with what they cost in the question itself.

use std::path::Path;

use bma_mcphost::local::{self, Allowed, Approval, Chosen, Local, WriteError};
use bma_mcphost::pin::{Runner, is_absolute_plain};
use bma_sandbox::{Exception, Mode, Open, Why, leads, places};
use bma_types::ConnectionId;

use crate::Env;
use crate::cmd::{stdio_mode, stdio_stands::Here};

/// The kinds of places no server reaches.
const CLOSED: &str = "closed to every server here, but for the exceptions below: hidden places of your home (but the folders \
    with programs), saved keys and sign-ins, your terminals, temporary files of other programs, \
    the helper's own files, and sockets";

/// Programs that start containers.
const ENGINES: &[&str] = &["docker", "nerdctl", "podman"];
/// The names of the sockets behind which one starts them.
const ENGINE_SOCKETS: &[&str] = &["containerd.sock", "docker.sock", "podman.sock"];
/// What a server that starts containers can do.
pub(crate) const CONTAINERS: &str =
    "a container started that way can read everything of yours, also what is closed to the server";

/// What lies on a drive of the Windows this Linux runs under.
const WINDOWS: &str = "that is a drive of your Windows: your home there holds keys, browsers and saved \
    sign-ins too";

/// Servers that start a browser, by the name of their package: full Chrome, unless they are told
/// where another one lies.
const BROWSERS: &[&str] = &[
    "@modelcontextprotocol/server-puppeteer",
    "@playwright/mcp",
    "chrome-devtools-mcp",
];

fn named(path: &Path, names: &[&str]) -> bool {
    path.file_name()
        .is_some_and(|name| names.iter().any(|each| name == *each))
}

/// The server `approval` admits is a program that starts containers.
pub(crate) fn is_engine(approval: &Approval) -> bool {
    let program = Path::new(&approval.package);
    approval.runner == Runner::Binary
        && (named(program, ENGINES) || named(&leads(program), ENGINES))
}

/// With `exception` the server of `connection` can start containers.
fn starts_containers(connection: ConnectionId, exception: &Exception, pins: &[Approval]) -> bool {
    let engines = match exception {
        Exception::Read(_) | Exception::Write(_) => return false,
        Exception::Socket(socket) => {
            named(socket, ENGINE_SOCKETS) || named(&leads(socket), ENGINE_SOCKETS)
        }
        Exception::OwnSockets if !opens_every_socket(exception) => return false,
        Exception::OwnSockets => false,
    };
    let mut its = pins.iter().filter(|pin| pin.connection == connection);
    engines || its.any(is_engine)
}

/// What a server may do with `exception`, after "may".
fn may(exception: &Exception) -> String {
    match exception {
        Exception::Read(path) => format!("read {}", path.display()),
        Exception::Write(path) => format!("read and write {}", path.display()),
        Exception::Socket(path) => format!("speak to {}", path.display()),
        Exception::OwnSockets => "make sockets of its own".to_owned(),
    }
}

/// What the person reads of a server that starts a browser where only `every` socket or none can be
/// opened ([`only_every_socket`]).
pub(crate) fn browser(approval: &Approval, every: bool) -> Option<String> {
    let starts_one = BROWSERS.contains(&approval.package.as_str());
    (starts_one && every).then(|| starts_a_browser(approval.connection))
}

/// This machine holds the rules, and cannot open the sockets of one server alone.
pub(crate) fn only_every_socket() -> bool {
    !bma_sandbox::sockets_one_by_one() && bma_sandbox::here().is_ok()
}

fn starts_a_browser(connection: ConnectionId) -> String {
    format!(
        "it starts a browser. Full Chrome does not start here: it makes a Unix socket of its own, \
         and this machine can only open every socket or none. chrome-headless-shell needs none: \
         give the server its path as the browser to start. On some systems, Ubuntu for one, it \
         also wants --no-sandbox, with this helper or without. That turns off the browser's own \
         guard: a web page that breaks out of it can then do what this server can. For full \
         Chrome: buffmyagent stdio reach allow {connection} --own-sockets, and then {}",
        Open::Sockets
    )
}

/// Whether an exception for one socket opens them all here.
fn opens_every_socket(exception: &Exception) -> bool {
    matches!(exception, Exception::Socket(_) | Exception::OwnSockets)
        && !bma_sandbox::sockets_one_by_one()
}

/// The question before an exception is written, with what it costs: for the place as it was typed
/// and for where its links lead, which is what is opened. `pins` are the servers approved here.
pub(crate) fn question(org: &str, allowed: &Allowed, pins: &[Approval]) -> Vec<String> {
    let (connection, exception) = (allowed.connection, &allowed.what);
    let mut lines = vec![format!(
        "{org}: the server of connection {connection} may {}",
        may(exception)
    )];
    let path = exception.path();
    let led = allowed.led.as_deref().filter(|led| Some(*led) != path);
    lines.extend(led.map(|led| format!("  it leads to {}", led.display())));
    let typed = path.and_then(places::holds);
    let behind = led
        .and_then(places::holds)
        .filter(|says| Some(*says) != typed);
    let windows = path
        .filter(|path| bma_sandbox::on_windows(path))
        .map(|_| WINDOWS);
    let costs = [typed, behind, windows].into_iter().flatten();
    lines.extend(costs.map(|costs| format!("  {costs}")));
    if starts_containers(connection, exception, pins) {
        lines.push(format!("  {CONTAINERS}"));
    }
    if opens_every_socket(exception) {
        lines.push(format!("  {}", Open::Sockets));
    }
    lines
}

/// Under what the scripts of a package run while it is installed, once the person allows that.
pub(crate) fn scripts() -> &'static str {
    if bma_sandbox::here().is_ok() {
        "RUN, kept from your keys like the server itself"
    } else {
        "RUN with nothing between them and your keys, like every server here"
    }
}

/// The question before the person agrees to `here`, what this machine leaves open; `None` when it
/// leaves nothing open.
pub(crate) fn agreement(org: &str, here: &Result<Vec<Open>, Why>) -> Option<Vec<String>> {
    match here {
        Ok(open) if open.is_empty() => None,
        Ok(open) => {
            let mut lines = vec![format!("{org}: servers may start on this machine although")];
            lines.extend(open.iter().map(|each| format!("  {each}")));
            Some(lines)
        }
        Err(why) => Some(vec![
            format!("{org}: servers may start on this machine unprotected"),
            "  each can read your keys, your saved sign-ins and the helper's own files".to_owned(),
            format!("  {why}"),
        ]),
    }
}

/// Writes what the person agreed to: `here`, as [`agreement`] asked.
pub(crate) fn agree(dir: &Path, here: &Result<Vec<Open>, Why>) -> Result<bool, WriteError> {
    match here {
        Ok(open) => local::agree(dir, open, false),
        Err(_) => local::agree(dir, &[], true),
    }
}

/// Why no exception can be made for this place; `None` when one can.
pub(crate) fn refused(env: &Env, exception: &Exception) -> Option<&'static str> {
    let path = exception.path()?;
    if !path.to_str().is_some_and(is_absolute_plain) {
        return Some("name the whole path, from / on and without `..`");
    }
    // The daemon's socket too: who reaches it stops and pauses what runs here.
    let own = [&env.config_dir, &env.state_dir, &env.daemon_socket];
    let inside = own.iter().any(|folder| {
        let folder = leads(folder);
        leads(path).starts_with(&folder) || path.starts_with(&folder)
    });
    inside.then_some("the helper's own files stay closed to every server")
}

/// What the person reads of an exception that opens nothing any more: its path leads elsewhere than
/// when they were asked. Whoever may write where the path lies can have turned it.
fn turned(allowed: &Allowed) -> Option<String> {
    let path = allowed.what.path().filter(|_| allowed.opens().is_none())?;
    let led = allowed.led.as_deref().unwrap_or(path);
    let flag = match allowed.what {
        Exception::Write(_) => " --write",
        Exception::Socket(_) => " --socket",
        Exception::Read(_) | Exception::OwnSockets => "",
    };
    Some(format!(
        "{0} may {1}: OPENS NOTHING. It led to {2} when you were asked, and leads to {3} now. If that \
         is what you want: buffmyagent stdio reach allow {0} {4}{flag}",
        allowed.connection,
        may(&allowed.what),
        led.display(),
        leads(path).display(),
        path.display()
    ))
}

/// The exceptions, one line each, with what a socket's costs here.
#[must_use]
pub fn exceptions(settings: &Local) -> Vec<String> {
    let reach = settings.reach().iter();
    reach
        .map(|allowed| {
            if let Some(turned) = turned(allowed) {
                return turned;
            }
            let price = if starts_containers(allowed.connection, &allowed.what, settings.pins()) {
                format!("  NOT PROTECTED: {CONTAINERS}")
            } else if opens_every_socket(&allowed.what) {
                "  NOT PROTECTED: it reaches every socket, the agent that holds your keys too"
                    .to_owned()
            } else {
                String::new()
            };
            format!("{} may {}{price}", allowed.connection, may(&allowed.what))
        })
        .collect()
}

/// The servers that run in a container, one line each: what holds such a one, and what does not. One
/// that is kept to a mode runs in none: it does not start.
#[must_use]
pub fn containers(settings: &Local, asked: &[Chosen]) -> Vec<String> {
    let on = settings.runner_on(Runner::Docker);
    let pins = settings.pins().iter();
    pins.filter(|pin| on && pin.runner == Runner::Docker)
        .filter(|pin| stdio_mode::kept(settings, asked, pin.connection) == Mode::None)
        .map(|pin| in_container(pin.connection))
        .collect()
}

fn in_container(connection: ConnectionId) -> String {
    format!(
        "{connection} runs in a container: Docker keeps it from your files, not the helper, which \
         gives it no folder. It reaches the network, and what listens there on this machine"
    )
}

/// Everything `stdio reach` prints; `asked` is what the definitions of the servers ask for.
pub(crate) fn lines(settings: &Local, asked: &[Chosen], env: &Env) -> Vec<String> {
    let here = Here::look(env);
    let mut lines = vec![here.stands(settings)];
    // Where no rules hold, nothing is closed to anybody.
    lines.extend(here.system.then(|| CLOSED.to_owned()));
    lines.extend(exceptions(settings));
    lines.extend(stdio_mode::lines(&here, settings, asked));
    lines.extend(containers(settings, asked));
    let browsers = settings.pins().iter().filter_map(|pin| {
        let line = browser(pin, here.system && !here.one_by_one)?;
        Some(format!("{}: {line}", pin.connection))
    });
    lines.extend(browsers);
    lines.push(
        "for one server: buffmyagent stdio reach allow <connection> <path> [--write|--socket]"
            .to_owned(),
    );
    lines.push(
        "to keep one closer: buffmyagent stdio reach mode <connection> <fs|fs_nonet>".to_owned(),
    );
    lines
}

#[cfg(test)]
#[path = "stdio_reach_tests.rs"]
mod tests;
