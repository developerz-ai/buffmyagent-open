//! `buffmyagent stdio ...`: what stdio MCP servers may run on this machine, per enrolment
//! (`105/09`, `bma_mcphost::local`). Every runner is off until a person turns it on here, and a
//! pin runs only once a person approved it here: `mcp.resolve` answers the integrity the web app
//! shows, and the person pastes it into `stdio pins add`. The cloud has no message that writes
//! `stdio.json`; this command is the only writer. The daemon reads the file on every message,
//! so it may run or not.

use std::path::Path;
use std::str::FromStr;

use bma_mcphost::local::{self, Approval, Local, STDIO_FILE, WriteError};
use bma_mcphost::pin::Runner;
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::local::enrolment_dir;
use crate::cmd::printable::say;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "stdio",
        usage: &[
            "buffmyagent stdio runners [on|off <npx|uvx|docker|binary>]   print, or turn on or off, the runners stdio MCP servers may use here",
            "buffmyagent stdio dirs [add|remove <absolute dir>]            print, or change, where a binary server may sit",
            "buffmyagent stdio pins                                        print the pins approved here",
            "buffmyagent stdio pins add <connection> <runner> <package> <version> <integrity> [--arg <a>]... [--env <NAME>]... [--install-scripts]",
            "buffmyagent stdio pins remove <connection>                    forget every pin approved for a connection",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `stdio`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    let Some(action) = Action::parse(&rest) else {
        say(&usage());
        return exit::USAGE;
    };
    let dir = match enrolment_dir(env, org) {
        Ok(dir) => dir,
        Err(status) => return status,
    };
    action.apply(&dir)
}

/// One command line, parsed.
enum Action {
    Runners,
    Runner(Runner, bool),
    Dirs,
    Dir(String, bool),
    Pins,
    Add(Approval),
    Remove(ConnectionId),
}

impl Action {
    fn parse(words: &[&str]) -> Option<Self> {
        Some(match words {
            ["runners"] => Self::Runners,
            ["runners", word @ ("on" | "off"), runner] => {
                Self::Runner(Runner::from_name(runner)?, *word == "on")
            }
            ["dirs"] => Self::Dirs,
            ["dirs", word @ ("add" | "remove"), path] => {
                Self::Dir((*path).to_owned(), *word == "add")
            }
            ["pins"] => Self::Pins,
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
                let mut flags = flags.iter();
                while let Some(flag) = flags.next() {
                    match *flag {
                        "--arg" => approval.args.push((*flags.next()?).to_owned()),
                        "--env" => approval.env.push((*flags.next()?).to_owned()),
                        "--install-scripts" => approval.install_scripts = true,
                        _ => return None,
                    }
                }
                Self::Add(approval)
            }
            _ => return None,
        })
    }

    fn apply(self, dir: &Path) -> i32 {
        let written = match self {
            Self::Runners | Self::Dirs | Self::Pins => return print(dir, &self),
            Self::Runner(runner, on) => local::set_runner(dir, runner, on),
            Self::Dir(path, true) => local::add_binary_dir(dir, Path::new(&path)),
            Self::Dir(path, false) => local::remove_binary_dir(dir, Path::new(&path)),
            Self::Add(approval) => local::add_pin(dir, &approval),
            Self::Remove(connection) => local::remove_pins(dir, connection),
        };
        match written {
            Ok(true) => out("done"),
            Ok(false) => out("unchanged"),
            Err(error) => return write_refused(&error),
        }
        exit::OK
    }
}

fn print(dir: &Path, what: &Action) -> i32 {
    let Ok(settings) = Local::load(dir) else {
        return refused(
            &format!("{STDIO_FILE} could not be read: nothing runs until it is fixed"),
            Code::HelperEnrolmentInvalid,
        );
    };
    match what {
        Action::Runners => {
            for runner in settings.runners() {
                out(&format!("on {}", runner.name()));
            }
        }
        Action::Dirs => {
            for path in settings.binary_dirs() {
                out(&path.display().to_string());
            }
        }
        _ => {
            for pin in settings.pins() {
                out(&format!(
                    "{} {} {} {} {} args={:?} env={:?} install_scripts={}",
                    pin.connection,
                    pin.runner.name(),
                    pin.package,
                    pin.version,
                    pin.integrity,
                    pin.args,
                    pin.env,
                    pin.install_scripts
                ));
            }
        }
    }
    exit::OK
}

fn write_refused(error: &WriteError) -> i32 {
    match error {
        WriteError::Invalid => {
            say(&format!("buffmyagent: {error}"));
            exit::USAGE
        }
        WriteError::Unreadable => refused(
            &format!("{STDIO_FILE} could not be read: fix or remove it first"),
            Code::HelperEnrolmentInvalid,
        ),
        WriteError::Io(_) => refused(
            &format!("{STDIO_FILE} could not be written"),
            Code::HelperPathRefused,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_command_lines_parse() {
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
        assert!(Action::parse(&add).is_some());
        let mut flagged = add.to_vec();
        flagged.extend([
            "--arg",
            "--stdio",
            "--env",
            "API_TOKEN",
            "--install-scripts",
        ]);
        let Some(Action::Add(approval)) = Action::parse(&flagged) else {
            panic!("did not parse")
        };
        assert_eq!(
            (approval.args, approval.env, approval.install_scripts),
            (
                vec!["--stdio".to_owned()],
                vec!["API_TOKEN".to_owned()],
                true
            )
        );
        let mut dangling = add.to_vec();
        dangling.push("--arg");
        assert!(Action::parse(&dangling).is_none());
        dangling.pop();
        dangling.push("--shell");
        assert!(Action::parse(&dangling).is_none());
    }
}
