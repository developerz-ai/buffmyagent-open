//! The loop beside the daemon: looks at the channel soon after a start, every six hours, and when
//! the cloud says to look; takes what is newer, and waits for a quiet moment to have it tried.

use std::time::Duration;

use tokio::time::{Instant, sleep};

use crate::error::UpdateError;
use crate::record::Tried;
use crate::updater::{Updater, now};

/// How long an update that is ready waits for the work to end. Then it is tried all the same, and
/// the daemon lets its requests end first, as at every stop.
const PATIENCE: Duration = Duration::from_secs(24 * 60 * 60);

/// What the loop has to know of the daemon it runs beside.
pub trait Daemon: Send + Sync {
    /// A tunnel is up.
    fn online(&self) -> bool;
    /// No run is active and no request is being answered.
    fn idle(&self) -> bool;
}

impl Updater {
    /// Runs until an update is ready to be tried: the daemon should then stop, and the service start
    /// it again. Without `service` nobody would, so the loop only looks, for `doctor`, and never
    /// returns. The same in a build that takes no release.
    pub async fn keep_up(&self, daemon: &dyn Daemon, helper: Option<&str>, service: bool) {
        if !self.takes_releases() {
            return std::future::pending().await;
        }
        let mut wait = part_of(self.config.times.first, 0);
        loop {
            tokio::select! {
                () = sleep(wait) => {}
                () = self.look.notified() => {}
            }
            match self.round(daemon, helper, service).await {
                Ok(true) => return,
                Ok(false) => {}
                Err(why) => tracing::warn!(code = %why.code(), "no update: {why}"),
            }
            wait = part_of(self.config.times.every, 75);
        }
    }

    /// One look, and what follows from it. `true`: a new program is ready, and this is the moment.
    async fn round(
        &self,
        daemon: &dyn Daemon,
        helper: Option<&str>,
        service: bool,
    ) -> Result<bool, UpdateError> {
        let Some(offer) = self.check(helper).await?.filter(|offer| offer.reached) else {
            return Ok(false);
        };
        let tried = self.records.read()?.tried;
        let waits = tried.is_some_and(|tried| tried.version == offer.version && self.waits(&tried));
        if !service || !self.auto() || waits {
            return Ok(false);
        }
        let ready = self.stage(&offer).await?;
        if !self.moment(daemon).await {
            return Ok(false);
        }
        // That took up to a day. A release that was taken back meanwhile, or followed by another, is
        // not the one to try, and a person may have turned updates off.
        if self.check(helper).await?.as_ref() != Some(&offer) || !self.auto() {
            return Ok(false);
        }
        tracing::info!(version = %offer.version, "a new version is ready: stopping to try it");
        self.records.change(|record| record.ready = Some(ready))?;
        Ok(true)
    }

    /// Whether a version that was tried is left alone for now. One that ended without a connection is
    /// not at fault for sure, so it has another chance after some days. One that was cut off may have
    /// taken the machine down with it: that is for a person to try again.
    fn waits(&self, tried: &Tried) -> bool {
        // Either side of now: a clock that was wrong and was set right leaves a date in the future.
        let since = Duration::from_secs(now().abs_diff(tried.at));
        !tried.ended || since < self.config.times.again
    }

    /// Waits until the helper is idle and online. Online, because a new version is judged by whether
    /// it connects: with the network away the best one would fail.
    async fn moment(&self, daemon: &dyn Daemon) -> bool {
        let until = Instant::now() + PATIENCE;
        loop {
            let late = Instant::now() >= until;
            if daemon.online() && (late || daemon.idle()) {
                return true;
            }
            if late {
                return false;
            }
            sleep(self.config.times.idle).await;
        }
    }
}

/// A random part of `whole`, from `least` percent to 100 percent and as much over it as `least` is
/// under it, so that helpers do not all ask at once.
fn part_of(whole: Duration, least: u32) -> Duration {
    let random = getrandom::u32().unwrap_or(0);
    let most = if least == 0 { 100 } else { 200 - least };
    whole * (least + random % (most - least + 1)) / 100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_are_spread() {
        let day = Duration::from_secs(1000);
        for _ in 0..1000 {
            assert!(part_of(day, 0) <= day);
            let around = part_of(day, 75);
            assert!((750..=1250).contains(&around.as_secs()), "{around:?}");
        }
    }
}
