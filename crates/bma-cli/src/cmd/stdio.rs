//! `buffmyagent stdio ...`: what stdio MCP servers may run on this machine, per enrolment
//! (`105/09`, `bma_mcphost::local`). Every runner is off until a person turns it on here, and a
//! pin runs only once a person approved it here: `mcp.resolve` answers the integrity the web app
//! shows, and the person pastes it into `stdio pins add`. The cloud has no message that writes
//! `stdio.json`; this command is the only writer, and a change that widens what may run (a
//! runner on, a directory, a registry, a pin) is shown and confirmed on the controlling terminal
//! first (`cmd::confirm`: never inside a helper run, never without a terminal). The daemon reads
//! the file on every message, so it may run or not.

use std::path::Path;

use std::sync::Arc;

use bma_daemon::install::open_keys;
use bma_mcphost::local::{self, Local, STDIO_FILE, WriteError};
use bma_types::Code;

use crate::cmd::common::{keystore, layout, org_flag, out, pick_org, refused};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::cmd::local::enrolment_dir;
use crate::cmd::printable::say;
use crate::cmd::stdio_args::Action;
use crate::cmd::{stdio_mode, stdio_reach, stdio_stands::Here};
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
            "buffmyagent stdio reach                                       what no server here can reach, what stays open, and the exceptions you made",
            "buffmyagent stdio reach allow <connection> <path> [--write|--socket]   let one server read a place, write it too, or speak to a socket",
            "buffmyagent stdio reach allow <connection> --own-sockets      let one server make sockets of its own, as full Chrome does",
            "buffmyagent stdio reach remove <connection> <path>|--own-sockets   close it again",
            "buffmyagent stdio reach mode <connection> <none|fs|fs_nonet>   keep one server to the system and its own folders, or to those and no network (docs/sandbox.md)",
            "buffmyagent stdio reach agree                                 agree to what this machine leaves open",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `stdio`, asking the controlling terminal before a change that widens what may run. The
/// enrolment's MAC key is read from the keystore so the file is sealed under it.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    install_key(env, org_flag(args).0).await;
    run_with(args, env, &Terminal::of(env))
}

/// Installs the MAC key of the enrolment `org` names, from the keystore. Without it,
/// nothing is written and the file reads as everything off.
pub(crate) async fn install_key(env: &Env, org: Option<&str>) {
    let Ok(slug) = pick_org(env, org) else { return };
    let Ok(store) = keystore(env).await else {
        return;
    };
    let layout = layout(env);
    let opened =
        tokio::task::spawn_blocking(move || open_keys(&layout, &slug, store.as_ref())).await;
    if let Ok(Ok((dirs, keys))) = opened {
        bma_approval::file_keys::install(&dirs.enrolment, Arc::new(keys.filemac));
    }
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
    // Before the question: nobody is asked for what is refused anyway.
    match &action {
        Action::Allow(allowed) => {
            if let Some(why) = stdio_reach::refused(env, &allowed.what) {
                return refused(why, Code::HelperPathRefused);
            }
        }
        // No word of theirs can stand for this machine, which has the rules.
        Action::Agree(Err(why)) if !why.holds_nothing() => {
            return refused(&why.to_string(), why.code());
        }
        _ => {}
    }
    let approved = Local::load(&dir).unwrap_or_default();
    if let Some(what) = action.widens(&slug, &approved)
        && let Err(code) = confirm.confirm(&what)
    {
        return refused("nothing was written", code);
    }
    // Whose server is allowed less, and whose mode was said.
    let (less, kept) = match &action {
        Action::Mode(connection, mode) => (*mode > approved.mode(*connection), Some(*connection)),
        Action::Disallow(..) => (true, None),
        _ => (false, None),
    };
    let written = match action {
        Action::Runners | Action::Dirs | Action::Registries | Action::Pins | Action::Reach => {
            return print(env, &slug, &dir, &action);
        }
        Action::Runner(runner, on) => local::set_runner(&dir, runner, on),
        Action::Dir(path, true) => local::add_binary_dir(&dir, Path::new(&path)),
        Action::Dir(path, false) => local::remove_binary_dir(&dir, Path::new(&path)),
        Action::Registry(registry, true) => local::add_registry(&dir, &registry),
        Action::Registry(registry, false) => local::remove_registry(&dir, &registry),
        Action::Add(approval, _) => local::add_pin(&dir, &approval),
        Action::Remove(connection) => local::remove_pins(&dir, connection),
        Action::Allow(allowed) => local::allow(&dir, allowed),
        Action::Disallow(connection, path) => local::disallow(&dir, connection, path.as_deref()),
        Action::Mode(connection, mode) => {
            local::set_mode(&dir, connection, approved.mode(connection), mode)
        }
        Action::Agree(here) => stdio_reach::agree(&dir, &here),
    };
    match written {
        Ok(true) => {
            out("done");
            if less {
                out(stdio_mode::STOPPED);
            }
        }
        Ok(false) => out("unchanged"),
        Err(error) => return write_refused(&error),
    }
    // Said now, not once an agent calls it: this machine may not have the mode.
    let settings = Local::load(&dir).unwrap_or_default();
    let asked = || stdio_mode::asked(env, &slug);
    let line = |its| stdio_mode::line(&Here::look(env), &settings, &asked(), its);
    if let Some(line) = kept.and_then(line) {
        out(&line);
    }
    exit::OK
}

fn print(env: &Env, slug: &str, dir: &Path, what: &Action) -> i32 {
    let settings = Local::load(dir)
        .ok()
        .filter(|settings| !settings.tampered());
    let Some(settings) = settings else {
        return refused(
            &format!(
                "{STDIO_FILE} could not be read or was not sealed by this helper: nothing runs \
                 until it is removed and written again"
            ),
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
        Action::Reach => {
            for line in stdio_reach::lines(&settings, &stdio_mode::asked(env, slug), env) {
                out(&line);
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
            &format!("{STDIO_FILE} could not be read or was not sealed here: remove it first"),
            Code::HelperEnrolmentInvalid,
        ),
        WriteError::NoKey => refused(
            "the enrolment's keys could not be read from the keystore",
            Code::HelperKeystoreUnavailable,
        ),
        WriteError::Changed => refused(
            "nothing was written: it was changed while you were asked. Look with `buffmyagent stdio \
             reach`, and say it again",
            Code::HelperApprovalRefused,
        ),
        WriteError::Io(_) => refused(
            &format!("{STDIO_FILE} could not be written"),
            Code::HelperPathRefused,
        ),
    }
}
