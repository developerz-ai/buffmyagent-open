//! `buffmyagent run`: the daemon, in the foreground. Logs go to stderr; it stops on SIGINT,
//! SIGTERM or `stop` on its socket.
//!
//! | Form | For | More than that |
//! |---|---|---|
//! | `run` | a person at a terminal | looks for updates, takes none: nobody would start it again |
//! | `run --service` | the service | first tries a new version that is ready, takes updates, ends at once with nothing enrolled |
//! | `run --service --tied` | `service host` on Windows | and stops when its standard input closes |
//! | `run --trial` | an old version that tries this one (`bma_update::trial`) | says `online` once a tunnel is up, and stops when its standard input closes |
//!
//! It ends with [`exit::OK`] when it was told to stop or has nothing to do, [`exit::RESTART`] when a
//! new version is to be started, [`exit::REFUSED`] when it could not run. The service definitions
//! under `install/` go by these.

use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bma_daemon::daemon::{Config, Core, run as daemon};
use bma_daemon::install::first_helper;
use bma_types::Code;
use bma_update::{Daemon, Outcome};
use tokio::io::{copy, sink, stdin};

use crate::cmd::common::{layout, out, refused};
use crate::cmd::printable::say;
use crate::cmd::service;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "run",
        usage: &["buffmyagent run                  run the helper daemon in the foreground"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Who started the daemon, and so what it does beside its work.
#[derive(Clone, Copy, Default)]
struct By {
    service: bool,
    tied: bool,
    trial: bool,
}

fn by(args: &[&str]) -> Option<By> {
    let (service, tied, trial) = match args {
        [] => (false, false, false),
        ["--service"] => (true, false, false),
        ["--service", "--tied"] => (true, true, false),
        ["--trial"] => (false, true, true),
        _ => return None,
    };
    Some(By {
        service,
        tied,
        trial,
    })
}

/// Runs `run`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let Some(by) = by(args) else {
        eprintln!("{}", usage());
        return exit::USAGE;
    };
    if by.service {
        if layout(env).enrolled().is_ok_and(|all| all.is_empty()) {
            say("buffmyagent: nothing is enrolled: the service starts after `buffmyagent enroll`");
            return exit::OK;
        }
        if new_version(env).await {
            return exit::RESTART;
        }
    }
    // Said here, in words: the daemon's own refusals are codes, and none of them names a folder.
    #[cfg(unix)]
    if let Some(why) = bma_daemon::ipc::path_refusal(&env.daemon_socket) {
        say(&format!("buffmyagent: the daemon could not start: {why}"));
        return exit::REFUSED;
    }
    let config = Config {
        layout: layout(env),
        socket: env.daemon_socket.clone(),
        options: bma_daemon::settings::options(),
    };
    let update = AtomicBool::new(false);
    let ended = daemon(config, |core| beside(core, env, by, &update)).await;
    match ended {
        Ok(()) if update.load(Ordering::Relaxed) => exit::RESTART,
        Ok(()) => exit::OK,
        Err(Code::HelperBusy) => {
            refused("another helper daemon already runs here", Code::HelperBusy)
        }
        Err(code) => refused("the daemon could not start", code),
    }
}

/// Tries the new version that is ready, if one is: `true` when it is installed now. Before anything
/// is opened: the new one needs the state directory for itself.
async fn new_version(env: &Env) -> bool {
    let Some(updater) = bma_update::configured().filter(|_| !service::runs(env)) else {
        return false;
    };
    match updater.try_ready().await {
        Ok(Some(Outcome::Installed(_))) => true,
        Ok(_) => false,
        Err(why) => {
            tracing::warn!(code = %why.code(), "the new version was not tried: {why}");
            false
        }
    }
}

/// What goes on beside the daemon. Done when the daemon should stop; `update` says that a new version
/// is why.
async fn beside(core: Arc<Core>, env: &Env, by: By, update: &AtomicBool) {
    tokio::select! {
        () = updates(core.as_ref(), env, by) => update.store(true, Ordering::Relaxed),
        () = closed(), if by.tied => {}
        () = says_online(core.as_ref()), if by.trial => {}
    }
}

/// Returns once a new version is ready to be tried.
async fn updates(core: &Core, env: &Env, by: By) {
    match bma_update::configured().filter(|_| !by.trial) {
        Some(updater) => {
            let helper = first_helper(&layout(env));
            updater.keep_up(core, helper.as_deref(), by.service).await;
        }
        None => pending().await,
    }
}

/// Returns once standard input is closed: whoever started this is gone, or wants it to stop.
async fn closed() {
    let _ = copy(&mut stdin(), &mut sink()).await;
}

async fn says_online(core: &Core) {
    while !core.online() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    out(bma_update::trial::ONLINE);
    pending().await
}
