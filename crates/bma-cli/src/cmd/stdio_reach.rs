//! `buffmyagent stdio reach`: what a local server cannot reach on this machine, what stays open,
//! and the exceptions its person made (`105/12`). Every sentence says what can happen, never which
//! kernel lacks what. Reading is free; an exception and an agreement are asked on the terminal like
//! everything that widens (`cmd::confirm`), with what they cost in the question itself.

use std::path::{Path, PathBuf};

use bma_mcphost::local::{self, Approval, Local, WriteError};
use bma_mcphost::pin::Runner;
use bma_sandbox::{Exception, Open, Reach, Why, places};
use bma_types::ConnectionId;

use crate::Env;

/// The kinds of places no server reaches.
const CLOSED: &str = "closed to every server here: hidden places of your home (but the folders \
    with programs), saved keys and sign-ins, your terminals, temporary files of other programs, \
    the helper's own files, and sockets";

/// Programs that start containers.
const ENGINES: &[&str] = &["docker", "nerdctl", "podman"];
/// The names of the sockets behind which one starts them.
const ENGINE_SOCKETS: &[&str] = &["containerd.sock", "docker.sock", "podman.sock"];
/// What a server that starts containers can do.
pub(crate) const CONTAINERS: &str =
    "a container started that way can read everything of yours, also what is closed to the server";

/// Servers that start a browser, by the name of their package: full Chrome, unless they are told
/// where another one lies.
const BROWSERS: &[&str] = &[
    "@modelcontextprotocol/server-puppeteer",
    "@playwright/mcp",
    "chrome-devtools-mcp",
];

fn real(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

fn named(path: &Path, names: &[&str]) -> bool {
    path.file_name()
        .is_some_and(|name| names.iter().any(|each| name == *each))
}

/// The server `approval` admits is a program that starts containers.
pub(crate) fn is_engine(approval: &Approval) -> bool {
    let program = Path::new(&approval.package);
    approval.runner == Runner::Binary && (named(program, ENGINES) || named(&real(program), ENGINES))
}

/// With `exception` the server of `connection` can start containers.
fn starts_containers(connection: ConnectionId, exception: &Exception, pins: &[Approval]) -> bool {
    let engines = match exception {
        Exception::Read(_) | Exception::Write(_) => return false,
        Exception::Socket(socket) => {
            named(socket, ENGINE_SOCKETS) || named(&real(socket), ENGINE_SOCKETS)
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

/// What the person reads of a server that starts a browser, while this machine cannot open its own
/// sockets alone.
pub(crate) fn browser(approval: &Approval) -> Option<String> {
    let alone = bma_sandbox::here().is_err() || bma_sandbox::sockets_one_by_one();
    let starts_one = BROWSERS.contains(&approval.package.as_str());
    (starts_one && !alone).then(|| starts_a_browser(approval.connection))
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
/// and for where its links lead. `pins` are the servers approved here.
pub(crate) fn question(
    org: &str,
    connection: ConnectionId,
    exception: &Exception,
    pins: &[Approval],
) -> Vec<String> {
    let mut lines = vec![format!(
        "{org}: the server of connection {connection} may {}",
        may(exception)
    )];
    let typed = exception.path().and_then(places::holds);
    let behind = exception
        .path()
        .and_then(|path| places::holds(&real(path)))
        .filter(|holds| Some(*holds) != typed);
    lines.extend(
        [typed, behind]
            .into_iter()
            .flatten()
            .map(|holds| format!("  {holds}")),
    );
    if starts_containers(connection, exception, pins) {
        lines.push(format!("  {CONTAINERS}"));
    }
    if opens_every_socket(exception) {
        lines.push(format!("  {}", Open::Sockets));
    }
    lines
}

/// The question before the person agrees to what this machine leaves open; `None` when it leaves
/// nothing open.
pub(crate) fn agreement(org: &str) -> Option<Vec<String>> {
    match bma_sandbox::here() {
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

/// Writes what the person agreed to.
pub(crate) fn agree(dir: &Path) -> Result<bool, WriteError> {
    match bma_sandbox::here() {
        Ok(open) => local::agree(dir, &open, false),
        Err(_) => local::agree(dir, &[], true),
    }
}

/// Why no exception can be made for this place; `None` when one can.
pub(crate) fn refused(env: &Env, exception: &Exception) -> Option<&'static str> {
    let path = exception.path()?;
    let inside = [&env.config_dir, &env.state_dir].iter().any(|folder| {
        let folder = real(folder);
        real(path).starts_with(&folder) || path.starts_with(&folder)
    });
    inside.then_some("the helper's own files stay closed to every server")
}

/// Whether the rules hold here for a server with no exception: this system, then this person's own
/// folders, where a link or a second name of a key can stand in the way.
fn holds(env: &Env) -> Result<Vec<Open>, Why> {
    bma_sandbox::here()?;
    let helper = [&env.config_dir, &env.state_dir].map(|folder| real(folder));
    bma_sandbox::check(&Reach {
        home: env.home.clone().ok_or(Why::Place)?,
        keys: vec![helper[0].clone()],
        closed: helper.to_vec(),
        ..Reach::default()
    })
}

/// How this machine stands: one line, for `status` too.
#[must_use]
pub fn stands(settings: &Local, env: &Env) -> String {
    standing(&holds(env), settings.agreed(), settings.unprotected())
}

fn standing(here: &Result<Vec<Open>, Why>, agreed: &[Open], unprotected: bool) -> String {
    const AGREE: &str = "no server starts until you agree: buffmyagent stdio reach agree";
    match here {
        Ok(open) if open.is_empty() => "servers: kept from what is yours".to_owned(),
        Ok(open) => {
            let says: Vec<String> = open.iter().map(ToString::to_string).collect();
            let agreed = open.iter().all(|each| agreed.contains(each));
            let rest = if agreed { "you agreed to that" } else { AGREE };
            format!(
                "servers: partly kept from what is yours, {}. {rest}",
                says.join(", ")
            )
        }
        Err(why) if unprotected => {
            format!("servers: NOT PROTECTED, each can read your keys: {why}. You agreed to that")
        }
        Err(why @ Why::Unread { link: Some(_), .. }) => {
            format!("servers: only one that may read the place named here starts. {why}")
        }
        Err(why) if why.is_a_place() => format!("servers: none starts. {why}"),
        Err(why) => format!("servers: nothing keeps them from your keys: {why}. {AGREE}"),
    }
}

/// The exceptions, one line each, with what a socket's costs here.
#[must_use]
pub fn exceptions(settings: &Local) -> Vec<String> {
    let reach = settings.reach().iter();
    reach
        .map(|allowed| {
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

/// The servers that run in a container, one line each: what holds such a one, and what does not.
#[must_use]
pub fn containers(settings: &Local) -> Vec<String> {
    let on = settings.runner_on(Runner::Docker);
    let pins = settings.pins().iter();
    pins.filter(|pin| on && pin.runner == Runner::Docker)
        .map(|pin| in_container(pin.connection))
        .collect()
}

fn in_container(connection: ConnectionId) -> String {
    format!(
        "{connection} runs in a container: Docker keeps it from your files, not the helper, which \
         gives it no folder. It reaches the network, and what listens there on this machine"
    )
}

/// Everything `stdio reach` prints.
pub(crate) fn lines(settings: &Local, env: &Env) -> Vec<String> {
    let mut lines = vec![stands(settings, env), CLOSED.to_owned()];
    lines.extend(exceptions(settings));
    lines.extend(containers(settings));
    let browsers = settings.pins().iter().filter_map(|pin| {
        let line = browser(pin)?;
        Some(format!("{}: {line}", pin.connection))
    });
    lines.extend(browsers);
    lines.push(
        "for one server: buffmyagent stdio reach allow <connection> <path> [--write|--socket]"
            .to_owned(),
    );
    lines
}

#[cfg(test)]
#[path = "stdio_reach_tests.rs"]
mod tests;
