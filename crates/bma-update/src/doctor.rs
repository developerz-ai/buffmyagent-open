//! What `buffmyagent doctor` says about updates.

use crate::record::RECORD;
use crate::updater::{Updater, now};

/// A channel whose newest manifest is older than this is frozen, or this machine is kept from it: a
/// manifest is signed again at least this often.
const FROZEN_DAYS: u64 = 30;

/// One finding: whether it is fine, what it is, and what to do when it is not.
pub type Finding = (bool, String, &'static str);

impl Updater {
    /// The findings, the state of updates first.
    #[must_use]
    pub fn doctor(&self) -> Vec<Finding> {
        let current = self.current();
        if !self.takes_releases() {
            return vec![(
                true,
                format!("version {current}, updates off: this build carries no release key"),
                "",
            )];
        }
        let Ok(record) = self.records().read() else {
            return vec![(
                false,
                format!("updates off: {RECORD} in the state directory does not read"),
                "remove it, then turn updates on or off with `buffmyagent update auto`",
            )];
        };
        let updates = match (self.package(), record.auto) {
            (Some(_), _) => "by the package manager",
            (None, true) => "on",
            (None, false) => "off",
        };
        let channel = self.channel();
        let mut found = vec![(
            true,
            format!("version {current}, channel {channel}, updates {updates}"),
            "",
        )];
        if self.too_old() {
            found.push((
                false,
                format!("version {current} is too old to work"),
                "run `buffmyagent update`",
            ));
        }
        let days = now().saturating_sub(record.signed_at) / (24 * 60 * 60);
        let problem = record.problem.as_deref();
        if record.signed_at == 0 {
            if let Some(problem) = problem {
                found.push((
                    false,
                    format!("no release was read yet: {problem}"),
                    "check that this machine reaches github.com",
                ));
            }
        } else if days > FROZEN_DAYS {
            found.push((
                false,
                format!("the update channel shows nothing newer than {days} days"),
                "it is signed again every 30 days: check what stands between this machine and github.com",
            ));
        } else if let Some(problem) = problem {
            found.push((
                true,
                format!("the last look for updates failed: {problem}"),
                "",
            ));
        }
        if let Some(tried) = record.tried.filter(|tried| tried.version > current) {
            let (how, next) = if tried.ended {
                (
                    "did not connect",
                    "it is tried again after a few days, or now with `buffmyagent update`",
                )
            } else {
                (
                    "was cut off while it was tried",
                    "wait for the next release, or try it again with `buffmyagent update`",
                )
            };
            found.push((
                false,
                format!("version {} {how}: {current} goes on", tried.version),
                next,
            ));
        }
        found
    }
}
