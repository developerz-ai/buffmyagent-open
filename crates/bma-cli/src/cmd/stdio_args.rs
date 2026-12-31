//! The command lines of `buffmyagent stdio`, parsed, and the lines a person confirms before one
//! that widens what the helper may do is written.

use std::path::PathBuf;
use std::str::FromStr;

use bma_mcphost::local::{Allowed, Approval, Local};
use bma_mcphost::pin::Runner;
use bma_mcphost::var::Var;
use bma_sandbox::{Exception, Mode, Open, Why};
use bma_types::{ConnectionId, ItemId};

use crate::cmd::{stdio_mode, stdio_reach};

/// One command line.
pub enum Action {
    /// Print the runners on.
    Runners,
    /// Turn a runner on or off.
    Runner(Runner, bool),
    /// Print the `binary` directories.
    Dirs,
    /// List or unlist a `binary` directory.
    Dir(String, bool),
    /// Print the registries on the person's network.
    Registries,
    /// List or unlist a registry.
    Registry(String, bool),
    /// Print the approved pins.
    Pins,
    /// Approve a pin; the literal values as typed, by name, to show the person.
    Add(Approval, Vec<(String, String)>),
    /// Forget a connection's pins.
    Remove(ConnectionId),
    /// Print what servers here cannot reach, what stays open and every exception.
    Reach,
    /// Open one place for one connection's server.
    Allow(Allowed),
    /// Close it again; no path: the sockets of its own.
    Disallow(ConnectionId, Option<PathBuf>),
    /// Keep one connection's server closer than what is closed to every one, or no longer.
    Mode(ConnectionId, Mode),
    /// Agree to what this machine leaves open, or to that nothing holds: as it is now, so that what
    /// the person is asked is what is written.
    Agree(Result<Vec<Open>, Why>),
}

/// In place of a path: the sockets a server makes itself.
const OWN_SOCKETS: &str = "--own-sockets";

/// `NAME` (a secret), `NAME@<item uuid>` (that sealed item), `NAME=value` (a literal).
fn var(word: &str) -> Option<Var> {
    if let Some((name, value)) = word.split_once('=') {
        return Some(Var::literal(name, value));
    }
    match word.split_once('@') {
        Some((name, item)) => Some(Var::secret(name, Some(ItemId::from_str(item).ok()?))),
        None => Some(Var::secret(word, None)),
    }
}

impl Action {
    /// Reads `words` (after `stdio`); `None` for anything else.
    #[must_use]
    pub fn parse(words: &[&str]) -> Option<Self> {
        Some(match words {
            ["runners"] => Self::Runners,
            ["runners", word @ ("on" | "off"), runner] => {
                Self::Runner(Runner::from_name(runner)?, *word == "on")
            }
            ["dirs"] => Self::Dirs,
            ["dirs", word @ ("add" | "remove"), path] => {
                Self::Dir((*path).to_owned(), *word == "add")
            }
            ["registries"] => Self::Registries,
            ["registries", word @ ("add" | "remove"), registry] => {
                Self::Registry((*registry).to_owned(), *word == "add")
            }
            ["pins"] => Self::Pins,
            ["reach"] => Self::Reach,
            ["reach", "mode", connection, mode] => Self::Mode(
                ConnectionId::from_str(connection).ok()?,
                Mode::from_name(mode)?,
            ),
            ["reach", "agree"] => Self::Agree(bma_sandbox::here()),
            ["reach", "remove", connection, path] => {
                let path = (*path != OWN_SOCKETS).then(|| PathBuf::from(path));
                Self::Disallow(ConnectionId::from_str(connection).ok()?, path)
            }
            ["reach", "allow", connection, OWN_SOCKETS] => Self::Allow(Allowed::new(
                ConnectionId::from_str(connection).ok()?,
                Exception::OwnSockets,
            )),
            ["reach", "allow", connection, path, how @ ..] => {
                let path = PathBuf::from(path);
                let what = match how {
                    [] => Exception::Read(path),
                    ["--write"] => Exception::Write(path),
                    ["--socket"] => Exception::Socket(path),
                    _ => return None,
                };
                Self::Allow(Allowed::new(ConnectionId::from_str(connection).ok()?, what))
            }
            ["pins", "remove", connection] => {
                Self::Remove(ConnectionId::from_str(connection).ok()?)
            }
            [
                "pins",
                "add",
                connection,
                runner,
                package,
                version,
                integrity,
                flags @ ..,
            ] => {
                let mut approval = Approval::new(
                    ConnectionId::from_str(connection).ok()?,
                    Runner::from_name(runner)?,
                    package,
                    version,
                    integrity,
                );
                let mut literals = Vec::new();
                let mut flags = flags.iter();
                while let Some(flag) = flags.next() {
                    match *flag {
                        "--arg" => approval.args.push((*flags.next()?).to_owned()),
                        "--env" => {
                            let word = flags.next()?;
                            if let Some((name, value)) = word.split_once('=') {
                                literals.push((name.to_owned(), value.to_owned()));
                            }
                            approval.env.push(var(word)?);
                        }
                        "--lock" => approval.lock = Some((*flags.next()?).to_owned()),
                        "--install-scripts" => approval.install_scripts = true,
                        _ => return None,
                    }
                }
                Self::Add(approval, literals)
            }
            _ => return None,
        })
    }

    /// What a person confirms before this is written, `settings` being what they allowed so far;
    /// `None` for a line that only prints or narrows.
    #[must_use]
    pub fn widens(&self, org: &str, settings: &Local) -> Option<Vec<String>> {
        let lines = match self {
            Self::Runner(runner, true) => {
                vec![format!(
                    "{org}: stdio MCP servers may run with {}",
                    runner.name()
                )]
            }
            Self::Dir(path, true) => vec![format!("{org}: a binary server may sit under {path}")],
            Self::Registry(registry, true) => {
                vec![format!(
                    "{org}: docker may pull from {registry} on your network"
                )]
            }
            Self::Add(approval, literals) => approval_lines(org, approval, literals),
            Self::Allow(allowed) => stdio_reach::question(org, allowed, settings.pins()),
            Self::Mode(connection, mode) => {
                stdio_mode::question(org, settings, *connection, *mode)?
            }
            Self::Agree(here) => stdio_reach::agreement(org, here)?,
            _ => return None,
        };
        Some(lines)
    }
}

fn approval_lines(org: &str, approval: &Approval, literals: &[(String, String)]) -> Vec<String> {
    let mut lines = vec![
        format!("{org}: connection {} may run", approval.connection),
        format!(
            "  {} {} {} {}",
            approval.runner.name(),
            approval.package,
            approval.version,
            approval.integrity
        ),
        format!("  arguments {:?}", approval.args),
        format!(
            "  install scripts {}",
            if approval.install_scripts {
                stdio_reach::scripts()
            } else {
                "off"
            }
        ),
    ];
    for var in &approval.env {
        lines.push(match (&var.value_sha256, var.item) {
            (Some(hash), _) => match literals.iter().find(|(name, _)| *name == var.name) {
                // Shown as typed (made printable when shown): the person reads the value itself.
                Some((_, value)) => format!("  variable {} = {value}", var.name),
                None => format!("  variable {} = a value with sha256 {hash}", var.name),
            },
            (None, Some(item)) => format!("  variable {} = secret item {item}", var.name),
            (None, None) => format!("  variable {} = a secret sealed for it", var.name),
        });
    }
    if let Some(lock) = &approval.lock {
        lines.push(format!("  dependencies: the lock with digest {lock}"));
    }
    if stdio_reach::is_engine(approval) {
        lines.push(format!(
            "  it starts containers. Once it may speak to a socket: {}",
            stdio_reach::CONTAINERS
        ));
    }
    let every = stdio_reach::only_every_socket();
    lines.extend(stdio_reach::browser(approval, every).map(|line| format!("  {line}")));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_command_lines_parse_and_widening_ones_say_what_they_write() {
        let id = "0192f0c0-3333-7000-8000-000000000003";
        assert!(Action::parse(&["runners", "on", "npx"]).is_some());
        assert!(Action::parse(&["runners", "on", "bash"]).is_none());
        assert!(Action::parse(&["pins", "remove", "not-a-uuid"]).is_none());
        let add = [
            "pins",
            "add",
            id,
            "npx",
            "example-server",
            "1.0.0",
            "sha512-x",
        ];
        let mut flagged = add.to_vec();
        flagged.extend([
            "--arg",
            "--stdio",
            "--env",
            "API_TOKEN",
            "--env",
            "HOST=api.example.com",
        ]);
        flagged.extend(["--lock", "ab", "--install-scripts"]);
        let Some(Action::Add(approval, literals)) = Action::parse(&flagged) else {
            panic!("did not parse")
        };
        assert_eq!(approval.args, ["--stdio"]);
        assert_eq!(approval.env[0], Var::secret("API_TOKEN", None));
        assert_eq!(approval.env[1], Var::literal("HOST", "api.example.com"));
        assert_eq!(approval.lock.as_deref(), Some("ab"));
        let shown = Action::Add(approval, literals)
            .widens("acme", &Local::default())
            .unwrap()
            .join("\n");
        assert!(shown.contains("install scripts RUN"), "{shown}");
        assert!(shown.contains("HOST = api.example.com"), "{shown}");
        for line in [
            ["runners", "off", "npx"].as_slice(),
            &["pins", "remove", id],
            &["pins"],
        ] {
            let action = Action::parse(line).unwrap();
            assert!(action.widens("acme", &Local::default()).is_none());
        }
        let mut dangling = add.to_vec();
        dangling.push("--arg");
        assert!(Action::parse(&dangling).is_none());
        dangling.pop();
        dangling.push("--shell");
        assert!(Action::parse(&dangling).is_none());
    }
}
