//! Processes read from `/proc` with this file's own parser, never from what the crate believes,
//! and a [`Cleanup`] that kills what a test started even when it fails.

use std::time::{Duration, Instant};

/// `(pid, ppid, session, state, start)` of `pid`.
pub fn stat(pid: i32) -> Option<(i32, i32, i32, char, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = text.rsplit_once(')')?;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    Some((
        pid,
        fields[1].parse().ok()?,
        fields[3].parse().ok()?,
        fields[0].chars().next()?,
        fields[19].parse().ok()?,
    ))
}

/// Running (not zombie) processes of `session`.
pub fn in_session(session: i32) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(stat)
        .filter(|(_, _, sid, state, _)| *sid == session && *state != 'Z' && *state != 'X')
        .map(|(pid, ..)| pid)
        .collect()
}

/// Running processes whose working directory is under `dir`.
pub fn running_under(dir: &std::path::Path) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| running(*pid))
        .filter(|pid| {
            std::fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|cwd| cwd.starts_with(dir))
        })
        .collect()
}

/// `pid` is a running process (not a zombie).
pub fn running(pid: i32) -> bool {
    stat(pid).is_some_and(|(_, _, _, state, _)| state != 'Z' && state != 'X')
}

/// Waits, bounded, until `check` holds.
pub async fn until(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

/// A pid a script wrote to `path`, once it is there.
pub async fn pid_in(path: &std::path::Path) -> i32 {
    let mut found = None;
    until(Duration::from_secs(10), || {
        found = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| t.trim().parse().ok());
        found.is_some()
    })
    .await;
    found.unwrap_or_else(|| panic!("no pid in {}", path.display()))
}

/// Kills, on drop, every running process of the sessions and pids it was given.
#[derive(Default)]
pub struct Cleanup {
    sessions: Vec<i32>,
    pids: Vec<(i32, u64)>,
}

impl Cleanup {
    pub fn session(&mut self, session: i32) {
        if !self.sessions.contains(&session) {
            self.sessions.push(session);
        }
    }

    pub fn pid(&mut self, pid: i32) {
        if let Some((.., start)) = stat(pid) {
            self.pids.push((pid, start));
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        use rustix::process::{Pid, Signal, kill_process};
        let mut targets = self.pids.clone();
        for session in &self.sessions {
            for pid in in_session(*session) {
                if let Some((.., start)) = stat(pid) {
                    targets.push((pid, start));
                }
            }
        }
        for (pid, start) in targets {
            if stat(pid).is_some_and(|(.., now)| now == start) {
                let _ = kill_process(Pid::from_raw(pid).unwrap(), Signal::KILL);
            }
        }
    }
}

/// The program's pid under the trampoline `leader` (the name the trampoline gives itself).
pub fn program_of(leader: i32) -> Option<i32> {
    let text = std::fs::read_to_string(format!("/proc/{leader}/stat")).ok()?;
    let name = &text[text.find('(')? + 1..text.rfind(')')?];
    match bma_proc::supervise::program_end(name)? {
        bma_proc::supervise::ProgramEnd::Running(pid) => Some(pid),
        _ => None,
    }
}
