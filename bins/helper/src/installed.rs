//! What the installed program knows of itself: its path and version for the updates, and what a
//! service that runs it has to be told.

use std::path::{Path, PathBuf};

use bma_cli::Env;
use bma_cli::cmd::service::{self, FOLDERS, Place};
use bma_daemon::Net;
use bma_update::{Config, Release, Times, Updater};

use crate::folders::Folders;
use crate::var;

/// The variables a service does not get at sign-in and the helper reads, beside the ones that name its
/// folders. `PATH` is where the runners of local servers are found, and a service's own is short.
const HANDED_ON: [&str; 5] = [
    "PATH",
    "LANG",
    "BMA_HANDLE_TTL_SECONDS",
    "BMA_HANDLE_ENROLMENT_MIB",
    "BMA_HANDLE_MAX_MIB",
];

/// Sets up the updates and the service. Without its own path the program can do neither, and says so
/// when it is asked.
pub(crate) fn configure(env: &Env, folders: &Folders, net: &Net) {
    let Some(exe) = own_path() else {
        tracing::warn!("own executable unknown: no updates, no service");
        return;
    };
    let config = var("XDG_CONFIG_HOME").map(PathBuf::from);
    if let Some(folder) = service::folder(env.home.as_deref(), config) {
        let installs = match var("LOCALAPPDATA") {
            Some(local) if cfg!(windows) => PathBuf::from(local).join("Programs/BuffMyAgent"),
            _ => env.home.clone().unwrap_or_default().join(".local/bin"),
        };
        let shell = HANDED_ON.iter().map(|name| (*name, var(name)));
        let named = FOLDERS.iter().map(|name| (*name, folders.var(name)));
        let vars = shell
            .chain(named)
            .filter_map(|(name, value)| Some((name.to_owned(), value?)));
        let running = folders.of_the_service();
        service::configure(Place {
            exe: exe.clone(),
            installs: installs.canonicalize().unwrap_or(installs),
            folder,
            vars: vars.collect(),
            runs_in: (running.config(), running.state()),
            user: format!(
                "{}\\{}",
                var("USERDOMAIN").unwrap_or_default(),
                var("USERNAME").unwrap_or_default()
            ),
        });
    }
    let (Ok(trust), Ok(current)) = (net.trust(), bma_daemon::hello::HELPER_VERSION.parse()) else {
        tracing::warn!("no TLS roots, or a version that is none: no updates");
        return;
    };
    let mut config = Config {
        release: Release::compiled(),
        exe,
        state_dir: env.state_dir.clone(),
        current,
        net: bma_update::Net {
            trust,
            loopback: net.app_private(),
        },
        times: Times::default(),
    };
    for_tests(&mut config);
    bma_update::configure(Updater::new(config));
}

/// This program, links followed. On Windows as it is: a path with its links followed has a form
/// there that other programs do not read.
fn own_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    if cfg!(windows) {
        return Some(exe);
    }
    Path::canonicalize(&exe).ok()
}

/// A test's release channel: the root key, the folder of the channel's files, and how long a new
/// version has to connect, in milliseconds.
#[cfg(debug_assertions)]
fn for_tests(config: &mut Config) {
    let (Some(root), Some(base)) = (var("BMA_TEST_UPDATE_ROOT"), var("BMA_TEST_UPDATE_BASE"))
    else {
        return;
    };
    config.release.root = bma_update::sshsig::public_key(&root);
    config.release.channel = "stable".to_owned();
    config.release.base = base;
    config.release.hosts = vec!["127.0.0.1".to_owned()];
    let soon = std::time::Duration::from_millis(100);
    let connect = var("BMA_TEST_UPDATE_CONNECT_MS").and_then(|ms| ms.parse().ok());
    config.times = Times {
        first: soon,
        every: soon * 10,
        idle: soon,
        connect: std::time::Duration::from_millis(connect.unwrap_or(5000)),
        ..Times::default()
    };
}

#[cfg(not(debug_assertions))]
fn for_tests(_config: &mut Config) {}
