//! `buffmyagent service …`: the helper as a service of the person who runs this. It starts when they
//! sign in, runs with their rights, and nothing of it needs root or an administrator.
//!
//! | System | The service | Kept in |
//! |---|---|---|
//! | Linux | a systemd user unit | `~/.config/systemd/user/buffmyagent.service` |
//! | macOS | a LaunchAgent | `~/Library/LaunchAgents/com.buffmyagent.helper.plist` |
//! | Windows | a scheduled task at sign-in | the Task Scheduler, `BuffMyAgent` |
//!
//! The service runs `run --service` (on Windows through [`host`]). What that ends with is what the
//! service goes by: 0 stays down, [`exit::RESTART`] and a failure start it again.
//!
//! Whether the helper runs is not asked of the service but of the lock that every daemon holds on
//! its state directory, so the answer is one on every system.

mod defined;
mod definition;
mod host;
mod manager;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use bma_types::Code;
use tokio::time::{Instant, sleep};

use crate::cmd::common::{layout, out, refused};
use crate::cmd::confirm;
use crate::cmd::printable::say;
use crate::{Command, Env, exit, usage};

pub use defined::{FOLDERS, Vars, defined};
pub use definition::Place;

inventory::submit! {
    Command {
        name: "service",
        usage: &[
            "buffmyagent service install          start the helper at every sign-in, as you",
            "buffmyagent service start            start it now, or again",
            "buffmyagent service stop             stop it until the next sign-in",
            "buffmyagent service status           say whether it is installed and runs",
            "buffmyagent service uninstall        stop it and remove the service",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// How long the helper has to be up, and to be gone: it lets its requests end for 25 s.
const UP: Duration = Duration::from_secs(10);
const GONE: Duration = Duration::from_secs(45);
/// How often a service is started that does not come up, and how long each start has.
const STARTS: u8 = 3;
const STARTED: Duration = Duration::from_secs(2);

static PLACE: OnceLock<Place> = OnceLock::new();

/// Sets, once, what a service on this machine is made with. The binary reads it from its
/// environment.
pub fn configure(place: Place) -> bool {
    PLACE.set(place).is_ok()
}

/// What a service on this machine is made with.
pub(crate) fn place() -> Result<&'static Place, String> {
    PLACE
        .get()
        .ok_or_else(|| "this program knows no path of its own, or no HOME".to_owned())
}

/// Whether the command `args` acts on the helper that is installed, and so goes by the folders of its
/// service and not by those of the shell. The binary asks before it opens anything.
#[must_use]
pub fn acts_on_it(args: &[String]) -> bool {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["service", form, ..] => !matches!(*form, "install" | "host"),
        [name, ..] => matches!(*name, "update" | "uninstall"),
        [] => false,
    }
}

/// Refuses from inside a helper run: what runs there does not decide how the helper runs.
pub(crate) async fn outside_a_run(env: &Env) -> Result<(), String> {
    let env = env.clone();
    let outside = tokio::task::spawn_blocking(move || confirm::outside_a_run(&env)).await;
    match outside {
        Ok(Ok(())) => Ok(()),
        _ => Err("nothing was changed".to_owned()),
    }
}

/// Runs `service`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let done = match args {
        ["install"] => install(env).await,
        ["start"] => return start(env).await,
        ["stop"] => stop(env).await,
        ["status"] => return status(env).await,
        ["uninstall"] => uninstall(env).await,
        ["host"] => return host::run().await,
        // For the install script: what this helper saw of the update channel is kept there.
        ["folder"] => Ok(env.state_dir.display().to_string()),
        _ => {
            eprintln!("{}", usage());
            return exit::USAGE;
        }
    };
    match done {
        Ok(said) => {
            out(&said);
            exit::OK
        }
        Err(why) => refused(&why, Code::HelperUnsupported),
    }
}

async fn install(env: &Env) -> Result<String, String> {
    outside_a_run(env).await?;
    let place = place()?;
    if let Some(why) = place.refusal() {
        return Err(why);
    }
    manager::install(place).await?;
    let mut said = "The service is installed: the helper starts when you sign in.".to_owned();
    if cfg!(target_os = "linux") {
        said.push_str(
            "\nOn a machine nobody signs in to, let it run all the same with: loginctl enable-linger",
        );
    }
    Ok(said)
}

async fn start(env: &Env) -> i32 {
    if layout(env).enrolled().is_ok_and(|all| all.is_empty()) {
        say("buffmyagent: nothing is enrolled yet: run `buffmyagent enroll`");
        return exit::NOTHING_ENROLLED;
    }
    match started(env).await {
        Ok(()) => {
            out("The helper runs.");
            exit::OK
        }
        Err(why) => refused(&why, Code::HelperOffline),
    }
}

/// Starts the helper, one that runs already again: with a new program, or a new enrolment.
pub(crate) async fn started(env: &Env) -> Result<(), String> {
    restart(env).await?;
    if holds(env, true, UP).await {
        return Ok(());
    }
    Err("the service was started and the helper is not up: run `buffmyagent doctor`".to_owned())
}

/// Has the service start the helper, one that runs already again. It may not be up yet after this.
pub(crate) async fn restart(env: &Env) -> Result<(), String> {
    if !manager::installed(place()?) {
        return Err("there is no service: run `buffmyagent service install`".to_owned());
    }
    stop(env).await?;
    // launchd and the task scheduler pass over a start while the process before is still ending, and
    // it lets go of the state directory a moment before it is gone. For one that runs it says nothing.
    for _ in 0..STARTS {
        manager::start().await?;
        if holds(env, true, STARTED).await {
            break;
        }
    }
    Ok(())
}

/// Stops the helper that the service started. The service is told also when no helper runs: it may be
/// about to start one again.
pub(crate) async fn stop(env: &Env) -> Result<String, String> {
    let ran = runs(env);
    let installed = manager::installed(place()?);
    if installed {
        let told = manager::stop().await;
        // That there is nothing to stop is no failure.
        if ran {
            told?;
        }
    }
    if !ran || (installed && gone(env).await) {
        return Ok("The helper is stopped.".to_owned());
    }
    Err("a helper runs that the service did not start: end the `buffmyagent run` it was started with"
        .to_owned())
}

/// Stops the helper and removes the service.
pub(crate) async fn uninstall(env: &Env) -> Result<String, String> {
    outside_a_run(env).await?;
    let place = place()?;
    if !manager::installed(place) {
        return Ok("There is no service.".to_owned());
    }
    stop(env).await?;
    manager::uninstall(place).await?;
    Ok("The service is removed.".to_owned())
}

/// Exit 0 while the helper runs.
async fn status(env: &Env) -> i32 {
    let installed = match place() {
        Ok(place) => manager::installed(place),
        Err(_) => false,
    };
    let runs = runs(env);
    out(match (installed, runs) {
        (true, true) => "the service is installed, and the helper runs",
        (true, false) => "the service is installed, and the helper does not run",
        (false, true) => "there is no service: this helper was started by hand",
        (false, false) => "there is no service, and no helper runs",
    });
    if runs { exit::OK } else { exit::REFUSED }
}

/// Whether the service is there and runs the helper with these folders: `enroll` and `update` start it
/// again then.
pub(crate) fn installed(env: &Env) -> bool {
    match place() {
        Ok(place) => {
            let same = (&place.runs_in.0, &place.runs_in.1) == (&env.config_dir, &env.state_dir);
            same && manager::installed(place)
        }
        Err(_) => false,
    }
}

/// Whether a daemon holds the state directory.
pub(crate) fn runs(env: &Env) -> bool {
    layout(env).daemon_holds() == Some(true)
}

/// Waits until no daemon holds the state directory. `false`: one still does.
pub(crate) async fn gone(env: &Env) -> bool {
    holds(env, false, GONE).await
}

/// Waits until a daemon does, or does not, hold the state directory.
async fn holds(env: &Env, up: bool, most: Duration) -> bool {
    let until = Instant::now() + most;
    while runs(env) != up {
        if Instant::now() > until {
            return false;
        }
        sleep(Duration::from_millis(200)).await;
    }
    true
}

/// The folder a person's services are defined in on this system. Empty on Windows, which keeps them
/// itself. `None` without a home folder: a definition in the folder this happens to run in is none.
#[must_use]
pub fn folder(home: Option<&Path>, config: Option<PathBuf>) -> Option<PathBuf> {
    if cfg!(windows) {
        return Some(PathBuf::new());
    }
    let home = home.filter(|home| home.is_absolute())?;
    if cfg!(target_os = "macos") {
        return Some(home.join("Library/LaunchAgents"));
    }
    let config = config.filter(|config| config.is_absolute());
    Some(
        config
            .unwrap_or_else(|| home.join(".config"))
            .join("systemd/user"),
    )
}
