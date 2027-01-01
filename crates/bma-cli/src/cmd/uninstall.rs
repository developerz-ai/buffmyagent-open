//! `buffmyagent uninstall [--yes]`: everything this helper brought to this machine goes. The helper is
//! stopped, then go each enrolment with its keys, the sign-in of `mcp`, the service, the files, and the
//! program last. The service's definition says where the folders are, so it stays until the keys are
//! gone: a run that was cut short finds them again. What cannot go is named at the end.
//!
//! Only files the helper makes are removed, each by its name. The folders go when they are empty then,
//! `logs/` and `reports/` too: a person may have named a folder of their own (`BMA_CONFIG_DIR`,
//! `BMA_STATE_DIR`) that had such ones before.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bma_control::log_file::{FILE as LOG, LOGS_DIR};
use bma_control::report::REPORTS_DIR;
use bma_daemon::install::remove;
use bma_daemon::keystore::{KEYS_FILE, KeyStore};
use bma_pairing::is_org_slug;
use bma_types::Code;

use crate::cmd::common::{ask_daemon, keystore, layout, out, refused};
use crate::cmd::prompt::yes;
use crate::cmd::service;
use crate::cmd::{mcp, printable::say};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "uninstall",
        usage: &["buffmyagent uninstall [--yes]    remove the helper, its keys and all it kept here"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// What the helper makes in its state directory, beside one folder for each enrolment.
const STATE: &[&str] = &[
    "daemon.lock",
    "daemon.sock",
    bma_update::record::RECORD,
    bma_update::record::RECORD_LOCK,
    bma_update::record::DOWNLOAD_LOCK,
];

/// Runs `uninstall`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() && args != ["--yes"] {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    if let Err(why) = service::outside_a_run(env).await {
        return refused(&why, Code::HelperApprovalRefused);
    }
    let enrolled = match layout(env).enrolled() {
        Ok(enrolled) => enrolled,
        Err(why) => return refused(&why.to_string(), why.into()),
    };
    if args.is_empty() {
        say(&format!(
            "This removes the helper from this machine: its service, its keys and files for {}, and \
             the program.",
            match enrolled.as_slice() {
                [] => "no org".to_owned(),
                orgs => orgs.join(", "),
            }
        ));
        if !yes("Remove it? [y/N] ").await {
            return refused("nothing was removed", Code::HelperApprovalRefused);
        }
    }
    match uninstall(env, &enrolled).await {
        Ok(left) if left.is_empty() => {
            out("The helper is removed. Nothing of it is left.");
            exit::OK
        }
        Ok(left) => {
            out("The helper is removed. Left here:");
            for left in left {
                out(&format!("  {left}"));
            }
            exit::OK
        }
        Err((why, code)) => refused(&format!("{why}. Run this again after that"), code),
    }
}

/// Removes everything; what is left, a line each.
async fn uninstall(env: &Env, enrolled: &[String]) -> Result<Vec<String>, (String, Code)> {
    let unsupported = |why| (why, Code::HelperUnsupported);
    if service::installed(env) {
        service::stop(env).await.map_err(unsupported)?;
    }
    if service::runs(env) {
        // One that was started by hand.
        let _ = ask_daemon(env, "stop").await;
        if !service::gone(env).await {
            return Err(("a helper still runs: end it".to_owned(), Code::HelperBusy));
        }
    }
    if !enrolled.is_empty() {
        let store = keystore(env).await;
        let store = store.map_err(|code| ("the keystore cannot be reached".to_owned(), code))?;
        for slug in enrolled {
            forget(env, slug, &store).await?;
        }
    }
    let signed_out = mcp::sign_out(env).await;
    if let Ok(bma_shim::SignedOut::RemovedHereOnly) = signed_out {
        out(
            "The sign-in of `buffmyagent mcp` is removed here. The hub did not confirm: revoke it in the web app.",
        );
    }
    out(&service::uninstall(env).await.map_err(unsupported)?);
    let mut left = files(env);
    left.extend(program());
    if let Err(code) = signed_out {
        left.push(format!(
            "a sign-in of `buffmyagent mcp`, if there was one: the keystore did not answer ({code})"
        ));
    }
    Ok(left)
}

/// Removes one enrolment, as `unenroll` does.
async fn forget(env: &Env, slug: &str, store: &Arc<dyn KeyStore>) -> Result<(), (String, Code)> {
    let (layout, store, name) = (layout(env), Arc::clone(store), slug.to_owned());
    tokio::task::spawn_blocking(move || remove(&layout, store.as_ref(), &name))
        .await
        .unwrap_or(Err(Code::HelperEnrolmentInvalid))
        .map_err(|code| (format!("{slug} could not be removed"), code))?;
    out(&format!(
        "{slug}: its keys and files are removed. The app was not told: revoke this helper in the web app."
    ));
    Ok(())
}

/// Removes the helper's own files and the folders that are empty then.
fn files(env: &Env) -> Vec<String> {
    let (state, config) = (&env.state_dir, &env.config_dir);
    let enrolments = config.join(bma_daemon::state::ENROLMENTS);
    let (logs, reports) = (state.join(LOGS_DIR), state.join(REPORTS_DIR));
    clear(&logs, |name| {
        name == LOG
            || between(name, LOG, "").is_some_and(|n| n.strip_prefix('.').is_some_and(number))
    });
    clear(&reports, |name| {
        between(name, "report-", ".tar").is_some_and(number)
    });
    clear(state, |name| {
        STATE.contains(&name) || between(name, "shim-", ".lock").is_some()
    });
    clear(&enrolments, |name| {
        between(name, "", ".lock").is_some_and(is_org_slug)
    });
    clear(config, |name| {
        let written =
            between(name, KEYS_FILE, "").is_some_and(|rest| rest.is_empty() || rest == ".lock");
        written || between(name, KEYS_FILE, ".tmp").is_some()
    });
    // The folder of the socket is the helper's only when it named it.
    let socket = env.daemon_socket.parent().filter(|dir| {
        let name = dir.file_name().unwrap_or_default().to_string_lossy();
        name.starts_with("buffmyagent")
    });
    let folders = [
        Some(logs.as_path()),
        Some(&reports),
        Some(state),
        Some(&enrolments),
        Some(config),
        socket,
    ];
    let left = folders.into_iter().flatten().filter(|folder| {
        let _ = fs::remove_dir(folder);
        folder.exists()
    });
    left.map(|folder| format!("{} (not empty)", folder.display()))
        .collect()
}

/// What `name` has between `start` and `end`.
fn between<'a>(name: &'a str, start: &str, end: &str) -> Option<&'a str> {
    name.strip_prefix(start)?.strip_suffix(end)
}

fn number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Removes the files in `folder` that `ours` names, and no folder. What does not go keeps the folder
/// from going, which is said.
fn clear(folder: &Path, ours: impl Fn(&str) -> bool) {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    for entry in entries.filter(|entry| ours(&entry.file_name().to_string_lossy())) {
        let _ = fs::remove_file(entry.path());
    }
}

/// Removes the program, when the install script put it where it is.
fn program() -> Vec<String> {
    let Ok(place) = service::place() else {
        return Vec::new();
    };
    let exe = &place.exe;
    if let Some(package) = bma_update::package::Package::of(exe) {
        return vec![format!("the package: {}", package.remove_command())];
    }
    if exe.parent() != Some(&place.installs) {
        return vec![format!(
            "the program, which was not installed: {}",
            exe.display()
        )];
    }
    let beside = |name: &str| place.installs.join(name);
    if cfg!(windows) || fs::read_link(beside("bma")).is_ok_and(|to| to == Path::new("buffmyagent"))
    {
        let _ = fs::remove_file(beside(if cfg!(windows) { "bma.cmd" } else { "bma" }));
    }
    let updates = ["new", "old"].map(|mark| bma_update::updater::beside(exe, mark));
    let left: Vec<PathBuf> = [exe.clone()]
        .into_iter()
        .chain(updates)
        .filter(|file| {
            let _ = fs::remove_file(file);
            file.exists()
        })
        .collect();
    // Windows does not remove a program that runs, and this is it.
    left.iter()
        .map(|file| format!("{} (remove it once this is done)", file.display()))
        .collect()
}
