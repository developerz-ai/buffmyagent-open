//! `buffmyagent service host`: what the scheduled task on Windows runs. The Task Scheduler starts a
//! program at sign-in and leaves it at that, so this does what systemd and launchd do elsewhere: it
//! starts the helper, and starts it again after an update or a failure, not after an end.
//!
//! The helper is tied to it: when the task is ended, the helper's standard input closes and it stops
//! by itself, its requests first.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use bma_types::Code;
use tokio::process::Command;
use tokio::time::{Instant, sleep};

use super::FOLDERS;
use crate::cmd::common::refused;
use crate::exit;

/// How long after a failure the helper is started again, and how often in [`SPAN`]: as the systemd
/// unit has it.
const AGAIN: Duration = Duration::from_secs(5);
const TRIES: usize = 5;
const SPAN: Duration = Duration::from_secs(600);

/// Runs `service host`.
pub(super) async fn run() -> i32 {
    match super::place() {
        Ok(place) => keep(&place.exe, AGAIN).await,
        Err(why) => refused(&why, Code::HelperUnsupported),
    }
}

/// The helper, tied to this process and in its usual folders: every command that acts on it takes it to
/// have none of these variables (`defined.rs`).
fn helper(exe: &Path) -> Command {
    let mut helper = Command::new(exe);
    helper
        .args(["run", "--service", "--tied"])
        .stdin(Stdio::piped())
        .kill_on_drop(true);
    for name in FOLDERS {
        helper.env_remove(name);
    }
    helper
}

/// Runs `exe run --service --tied` until it ends for good. The path is asked for anew each time: an
/// update puts another program there.
async fn keep(exe: &Path, again: Duration) -> i32 {
    let mut failed: Vec<Instant> = Vec::new();
    loop {
        let status = helper(exe).spawn();
        let status = match status {
            // The handle of its standard input lives in `child`, and closes when this process ends.
            Ok(mut child) => {
                let held = child.stdin.take();
                let status = child.wait().await;
                drop(held);
                status.ok().and_then(|status| status.code())
            }
            Err(_) => None,
        };
        match status {
            Some(exit::OK) => return exit::OK,
            Some(exit::RESTART) => continue,
            _ => {}
        }
        failed.retain(|at| at.elapsed() < SPAN);
        failed.push(Instant::now());
        if failed.len() >= TRIES {
            return refused(
                "the helper failed five times in ten minutes",
                Code::HelperOffline,
            );
        }
        sleep(again).await;
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// Runs a helper that ends with each of `ends` in turn: what the host ends with, and how often
    /// it started one.
    async fn kept(ends: &str) -> (i32, usize) {
        let dir = tempfile::tempdir().unwrap();
        let (exe, starts) = (dir.path().join("helper"), dir.path().join("starts"));
        let text = format!(
            "#!/bin/sh\n[ \"$*\" = 'run --service --tied' ] || exit 0\necho x >>'{0}'\n\
             set -- {ends}\nshift $(($(wc -l <'{0}') - 1))\nexit \"$1\"\n",
            starts.display()
        );
        std::fs::write(&exe, text).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ended = keep(&exe, Duration::from_millis(1)).await;
        (
            ended,
            std::fs::read_to_string(starts).unwrap().lines().count(),
        )
    }

    #[test]
    fn the_helper_is_started_without_the_variables_that_name_folders() {
        let helper = helper(Path::new("helper"));
        let without: Vec<_> = helper.as_std().get_envs().collect();
        for name in ["BMA_CONFIG_DIR", "BMA_STATE_DIR", "BMA_DAEMON_SOCKET"] {
            assert!(without.contains(&(name.as_ref(), None)), "{without:?}");
        }
    }

    #[tokio::test]
    async fn a_helper_is_started_again_after_an_update_and_a_failure_and_not_after_an_end() {
        assert_eq!(kept("0 0").await, (exit::OK, 1));
        assert_eq!(kept("3 3 0 0").await, (exit::OK, 3));
        assert_eq!(kept("1 3 1 0 0").await, (exit::OK, 4));
        assert_eq!(kept("1 1 1 1 1 0").await, (exit::REFUSED, 5));
    }
}
