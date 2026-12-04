//! `buffmyagent stdio ...`: what stdio MCP servers may run on this machine, per enrolment
//! (`105/09`, `bma_mcphost::local`). Every runner is off until a person turns it on here, and a
//! pin runs only once a person approved it here: `mcp.resolve` answers the integrity the web app
//! shows, and the person pastes it into `stdio pins add`. The cloud has no message that writes
//! `stdio.json`; this command is the only writer, and a change that widens what may run (a
//! runner on, a directory, a registry, a pin) is shown and confirmed on the controlling terminal
//! first (`cmd::confirm`: never inside a helper run, never without a terminal). The daemon reads
//! the file on every message, so it may run or not.

use std::path::Path;

use bma_mcphost::local::{self, Local, STDIO_FILE, WriteError};
use bma_types::Code;

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::cmd::local::enrolment_dir;
use crate::cmd::printable::say;
use crate::cmd::stdio_args::Action;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "stdio",
        usage: &[
            "buffmyagent stdio runners [on|off <npx|uvx|docker|binary>]   print, or turn on or off, the runners stdio MCP servers may use here",
            "buffmyagent stdio dirs [add|remove <absolute dir>]            print, or change, where a binary server may sit",
            "buffmyagent stdio registries [add|remove <host[:port]>]       print, or change, the docker registries on your network a pin may name",
            "buffmyagent stdio pins                                        print the pins approved here",
            "buffmyagent stdio pins add <connection> <runner> <package> <version> <integrity> [--lock <digest>] [--arg <a>]... [--env <NAME>|<NAME>@<item>|<NAME>=<value>]... [--install-scripts]",
            "buffmyagent stdio pins remove <connection>                    forget every pin approved for a connection",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `stdio`, asking the controlling terminal before a change that widens what may run.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    run_with(args, env, &Terminal::of(env))
}

/// Runs `stdio` with `confirm` asked before a change that widens what may run.
pub fn run_with(args: &[&str], env: &Env, confirm: &dyn Confirm) -> i32 {
    let (org, rest) = org_flag(args);
    let Some(action) = Action::parse(&rest) else {
        say(&usage());
        return exit::USAGE;
    };
    let dir = match enrolment_dir(env, org) {
        Ok(dir) => dir,
        Err(status) => return status,
    };
    let slug = dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some(what) = action.widens(&slug)
        && let Err(code) = confirm.confirm(&what)
    {
        return refused("nothing was written", code);
    }
    let written = match action {
        Action::Runners | Action::Dirs | Action::Registries | Action::Pins => {
            return print(&dir, &action);
        }
        Action::Runner(runner, on) => local::set_runner(&dir, runner, on),
        Action::Dir(path, true) => local::add_binary_dir(&dir, Path::new(&path)),
        Action::Dir(path, false) => local::remove_binary_dir(&dir, Path::new(&path)),
        Action::Registry(registry, true) => local::add_registry(&dir, &registry),
        Action::Registry(registry, false) => local::remove_registry(&dir, &registry),
        Action::Add(approval) => local::add_pin(&dir, &approval),
        Action::Remove(connection) => local::remove_pins(&dir, connection),
    };
    match written {
        Ok(true) => out("done"),
        Ok(false) => out("unchanged"),
        Err(error) => return write_refused(&error),
    }
    exit::OK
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
        Action::Registries => {
            for registry in settings.registries() {
                out(registry);
            }
        }
        _ => {
            for pin in settings.pins() {
                out(&format!(
                    "{} {} {} {} {} args={:?} env={:?} install_scripts={} lock={}",
                    pin.connection,
                    pin.runner.name(),
                    pin.package,
                    pin.version,
                    pin.integrity,
                    pin.args,
                    pin.env,
                    pin.install_scripts,
                    pin.lock.as_deref().unwrap_or("-")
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
