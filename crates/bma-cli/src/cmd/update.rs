//! `buffmyagent update`: the update a person asks for.
//!
//! | Form | Does |
//! |---|---|
//! | `update` | installs the newest release: checked, then tried by the service, as an update by itself |
//! | `update --check` | says whether there is one |
//! | `update auto on`, `update auto off` | whether new releases are taken without asking |

use std::time::Duration;

use bma_types::Code;
use bma_update::record::Ready;
use bma_update::{Offer, UpdateError, Updater};
use serde_json::Value;
use tokio::time::{Instant, sleep};

use crate::cmd::common::{ask_daemon, layout, out, refused};
use crate::cmd::service;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "update",
        usage: &[
            "buffmyagent update               install the newest release",
            "buffmyagent update --check       say whether there is a newer release",
            "buffmyagent update auto on|off   take new releases without asking, or not",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Where a package is downloaded from.
const RELEASES: &str = "https://github.com/developerz-ai/buffmyagent-open/releases";
/// How long a trial may take beyond the time the new version has to connect: the old one ends its
/// work first, and the service waits a moment before it starts anything again.
const AROUND: Duration = Duration::from_secs(120);

/// Runs `update`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let Some(updater) = bma_update::configured() else {
        return refused(
            "this program does not know its own path",
            Code::HelperUnsupported,
        );
    };
    let done = match args {
        ["--check"] => check(env, updater).await.map(|_| exit::OK),
        ["auto", word @ ("on" | "off")] => auto(env, updater, *word == "on").await,
        [] => update(env, updater).await,
        _ => {
            eprintln!("{}", usage());
            return exit::USAGE;
        }
    };
    done.unwrap_or_else(|why| refused(&why.to_string(), why.code()))
}

/// Says what there is; the offer when it can be installed here and now.
async fn check(env: &Env, updater: &Updater) -> Result<Option<Offer>, UpdateError> {
    bma_daemon::state::private_dir(&env.state_dir)
        .map_err(|why| UpdateError::Disk(std::io::Error::other(why)))?;
    let helper = bma_daemon::install::first_helper(&layout(env));
    let current = updater.current();
    let Some(offer) = updater.check(helper.as_deref()).await? else {
        out(&format!("{current} is the newest release."));
        return Ok(None);
    };
    let version = offer.version;
    if let Some(package) = updater.package() {
        out(&format!(
            "{version} is out, and this helper came as a package. Download the new one from \
             {RELEASES}, then: {}",
            package.update_command()
        ));
        return Ok(None);
    }
    if !offer.reached {
        out(&format!(
            "{version} is on its way to a part of all helpers first, and has not reached this one."
        ));
        return Ok(None);
    }
    out(&format!("{version} is out. Installed: {current}."));
    Ok(Some(offer))
}

async fn auto(env: &Env, updater: &Updater, on: bool) -> Result<i32, UpdateError> {
    if !updater.takes_releases() {
        return Err(UpdateError::NoKey);
    }
    if let Err(why) = service::outside_a_run(env).await {
        return Ok(refused(&why, Code::HelperApprovalRefused));
    }
    bma_daemon::state::private_dir(&env.state_dir)
        .map_err(|why| UpdateError::Disk(std::io::Error::other(why)))?;
    updater.records().change(|record| record.auto = on)?;
    out(if on {
        "New releases are installed without asking."
    } else {
        "New releases are installed only with `buffmyagent update`."
    });
    Ok(exit::OK)
}

async fn update(env: &Env, updater: &Updater) -> Result<i32, UpdateError> {
    if let Err(why) = service::outside_a_run(env).await {
        return Ok(refused(&why, Code::HelperApprovalRefused));
    }
    let Some(offer) = check(env, updater).await? else {
        return Ok(exit::OK);
    };
    let (runs, serves) = (service::runs(env), service::installed(env));
    if runs && !serves {
        let why = "the helper runs and was started by hand: end it, then update";
        return Ok(refused(why, Code::HelperBusy));
    }
    let ready = updater.stage(&offer).await?;
    if runs && online(env).await {
        return tried(env, updater, ready).await;
    }
    // Nothing is connected now, so there is nothing to compare the new version with.
    let stopped = service::stop(env).await;
    if let Err(why) = stopped {
        return Ok(refused(&why, Code::HelperBusy));
    }
    updater.install_untried(&ready)?;
    out(&format!(
        "{} is installed. The helper was not connected, so whether the new version connects was not \
         tried.",
        offer.version
    ));
    if runs && let Err(why) = service::started(env).await {
        return Ok(refused(&why, Code::HelperOffline));
    }
    Ok(exit::OK)
}

/// Has the service try the new version, and says how that ended.
async fn tried(env: &Env, updater: &Updater, ready: Ready) -> Result<i32, UpdateError> {
    let version = ready.version;
    updater.records().change(|record| {
        (record.ready, record.tried) = (Some(ready.clone()), None);
    })?;
    out("The service starts the new version now. It is kept if it connects.");
    if let Err(why) = service::restart(env).await {
        return Ok(refused(&why, Code::HelperOffline));
    }
    let until = Instant::now() + updater.patience() + AROUND;
    while Instant::now() < until {
        sleep(Duration::from_millis(500)).await;
        if updater.installed(&ready) {
            out(&format!("{version} connected and is installed."));
            return Ok(exit::OK);
        }
        let record = updater.records().read()?;
        if record.tried.is_some_and(|tried| tried.ended) {
            let why = format!("{version} did not connect: {} goes on", updater.current());
            return Ok(refused(&why, Code::HelperOffline));
        }
    }
    let why = format!("whether {version} was installed is not known: see `buffmyagent doctor`");
    Ok(refused(&why, Code::HelperTimeout))
}

/// Whether a tunnel is up. A daemon that cannot be asked is taken to have one: then a trial decides,
/// and nothing is installed without. That is Windows; elsewhere `outside_a_run` refused before.
async fn online(env: &Env) -> bool {
    match ask_daemon(env, "status").await {
        Ok(answer) => answer["enrolments"]
            .as_array()
            .is_some_and(|rows: &Vec<Value>| rows.iter().any(|row| row["tunnel"] == "online")),
        Err(_) => true,
    }
}
