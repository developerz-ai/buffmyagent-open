//! Crash recovery (slice step 8). Each run leaves `{ run, pid, group, start, boot, members }` in
//! the state directory while it lives, its members (pid and start time) brought up to date by
//! every scan of the run; a daemon that starts after a crash stops what its predecessor left. A
//! record of another boot (or with none) names nothing alive now: it is dropped and nothing is
//! signalled.
//!
//! A pid alone is not a process: it is reused. When the trampoline is still there with the
//! recorded start time, the run is followed from it (its session and its descendants). Otherwise
//! only the recorded members whose start time still matches, and their descendants, are
//! stopped: a session id without its leader proves nothing, since it may be reused.

use std::path::{Path, PathBuf};

#[cfg(unix)]
use bma_types::Code;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::group::{Member, Tracker};
use crate::stop::Stopped;
#[cfg(target_os = "linux")]
use crate::stop::{Ladder, StopMode, stop};

/// One run's record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The run's id.
    pub run: String,
    /// The leader's pid.
    pub pid: i32,
    /// Its process group, which is also its session.
    pub group: i32,
    /// The leader's start time, in clock ticks after boot.
    pub start: u64,
    /// The kernel's boot id when the run started (Linux), which pid and start belong to.
    #[serde(default)]
    pub boot: Option<String>,
    /// The members of the last scan, `(pid, start)`, the trampoline included, at most 4096.
    #[serde(default)]
    pub members: Vec<(i32, u64)>,
}

/// This boot's id, from `/proc/sys/kernel/random/boot_id`; `None` elsewhere.
#[must_use]
pub fn boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty());
    #[cfg(not(target_os = "linux"))]
    let id = None;
    id
}

/// What a recovery did with one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    /// The run, for `bma-runs` to report.
    pub run: String,
    /// What was stopped and what survived.
    pub stopped: Stopped,
}

/// The records directory (`<state>/runs/`).
#[derive(Clone, Debug)]
pub struct Records {
    dir: PathBuf,
}

/// A run id is a file name here: a UUID or a slug, nothing else.
pub(crate) fn valid_run(run: &str) -> bool {
    !run.is_empty()
        && run.len() <= 64
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Records {
    /// Records under `dir`, made on first write with mode 0700.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Writes `record` whole, returning its file.
    #[cfg(unix)]
    pub(crate) fn write(&self, record: &Record) -> Result<PathBuf, Code> {
        if !valid_run(&record.run) {
            return Err(Code::HelperPathRefused);
        }
        std::fs::create_dir_all(&self.dir).map_err(|_| Code::HelperPathRefused)?;
        private(&self.dir, 0o700);
        let file = self.file(&record.run);
        let text = serde_json::to_vec(record).map_err(|_| Code::HelperPathRefused)?;
        crate::record_file::create(&file, &text).map_err(|_| Code::HelperPathRefused)?;
        Ok(file)
    }

    /// Replaces `record`'s file with it, only when the file is still there (a run's own
    /// updates): `false` once a stop or a recovery removed it.
    #[cfg(target_os = "linux")]
    pub(crate) fn replace(&self, record: &Record) -> Result<bool, Code> {
        let text = serde_json::to_vec(record).map_err(|_| Code::HelperPathRefused)?;
        crate::record_file::replace(&self.file(&record.run), &text)
            .map_err(|_| Code::HelperPathRefused)
    }

    fn file(&self, run: &str) -> PathBuf {
        self.dir.join(format!("{run}.json"))
    }

    /// Every record left, read and checked.
    pub fn list(&self) -> Vec<Record> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
            .filter_map(|entry| {
                let record = std::fs::read(entry.path())
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok())
                    .filter(|r| valid_run(&r.run) && r.pid > 1 && r.group == r.pid);
                if record.is_none() {
                    tracing::warn!("a run record could not be read: it is left for a person");
                }
                record
            })
            .collect()
    }

    /// Stops every run a crashed daemon left, straight to the kill. A record is removed once
    /// nothing of its run survives; one with survivors stays for the next start.
    pub async fn recover(&self) -> Vec<Recovered> {
        let mut out = Vec::new();
        for record in self.list() {
            let stopped = stop_left(&record).await;
            if stopped.survivors == 0 {
                let _ = std::fs::remove_file(self.file(&record.run));
            }
            out.push(Recovered {
                run: record.run,
                stopped,
            });
        }
        out
    }
}

#[cfg(target_os = "linux")]
async fn stop_left(record: &Record) -> Stopped {
    if record.boot.is_none() || record.boot != boot_id() {
        tracing::info!("a recorded run is of another boot: nothing to stop");
        return Stopped::default();
    }
    let leader = crate::procfs::stat(record.pid)
        .filter(|now| now.start == record.start)
        .map(|_| Member {
            pid: record.pid,
            start: record.start,
        });
    let tracker = std::sync::Arc::new(std::sync::Mutex::new(Tracker::new(
        record.group,
        record.start,
        leader,
        &record.members,
    )));
    stop(&tracker, Ladder::default(), StopMode::Kill).await
}

#[cfg(not(target_os = "linux"))]
async fn stop_left(record: &Record) -> Stopped {
    // Without /proc the start time cannot be compared: a reused pid must never be signalled, so
    // nothing is, and the record is reported as a survivor for a person to look at.
    let _ = record;
    Stopped {
        stopped: 0,
        survivors: 1,
    }
}

#[cfg(unix)]
fn private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}
