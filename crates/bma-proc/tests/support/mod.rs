//! Shared helpers for the process tests: the trampoline, scripted children, and a count of
//! processes read from `/proc` with this file's own parser, never from what the crate believes.
//! Every test holds a [`Cleanup`] that kills what it started, even when the test fails.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bma_broker::Needles;
use bma_proc::{ChildEnv, CommandSpec, Ladder, Program, Sandbox, Spawner, Stdin, WorkDir, probe};

/// A test's scratch directory under `<worktree>/tmp/11/`.
pub fn scratch() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/11");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("proc-")
        .tempdir_in(std::fs::canonicalize(root).unwrap())
        .unwrap()
}

pub fn trampoline() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bma-proc-trampoline"))
}

/// A spawner with a short ladder.
pub fn spawner() -> Spawner {
    Spawner::new(trampoline()).with_ladder(Ladder {
        interrupt: Duration::from_millis(300),
        terminate: Duration::from_millis(300),
        kill: Duration::from_secs(1),
        last: Duration::from_secs(2),
    })
}

pub fn program(name: &str) -> Program {
    probe::find(name, &[PathBuf::from("/bin"), PathBuf::from("/usr/bin")]).unwrap()
}

pub fn base_env() -> ChildEnv {
    ChildEnv::new().base("PATH", "/usr/bin:/bin").unwrap()
}

/// A run of `sh -c <script>` in a fresh directory under `dir`.
pub fn sh(dir: &Path, name: &str, script: &str) -> CommandSpec {
    CommandSpec {
        program: program("sh"),
        args: vec![OsString::from("-c"), OsString::from(script)],
        env: base_env(),
        cwd: WorkDir::create(dir, name).unwrap(),
        stdin: Stdin::Null,
        sandbox: Sandbox::Off,
        proxy: None,
        redact: Needles::none(),
    }
}

/// `(pid, ppid, session, state, start)` of `pid`, parsed here.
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

/// Running (not zombie) processes of session `session`.
pub fn in_session(session: i32) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(stat)
        .filter(|(_, _, sid, state, _)| *sid == session && *state != 'Z' && *state != 'X')
        .map(|(pid, ..)| pid)
        .collect()
}

/// `pid` is a running process (not a zombie).
pub fn running(pid: i32) -> bool {
    stat(pid).is_some_and(|(_, _, _, state, _)| state != 'Z' && state != 'X')
}

/// Waits (bounded) until `check` holds.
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

/// Waits until the file at `path` holds a pid, and returns it.
pub async fn pid_in(path: &Path) -> i32 {
    let mut found = None;
    until(Duration::from_secs(10), || {
        found = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse().ok());
        found.is_some()
    })
    .await;
    found.unwrap_or_else(|| panic!("no pid written to {}", path.display()))
}

/// Kills, on drop, every running process of the sessions and pids it was given (only what
/// this test started).
#[derive(Default)]
pub struct Cleanup {
    sessions: Vec<i32>,
    pids: Vec<(i32, u64)>,
}

impl Cleanup {
    pub fn session(&mut self, session: i32) {
        self.sessions.push(session);
    }

    pub fn pid(&mut self, pid: i32) {
        if let Some((.., start)) = stat(pid) {
            self.pids.push((pid, start));
        }
    }
}

#[cfg(unix)]
impl Drop for Cleanup {
    fn drop(&mut self) {
        use rustix::process::{Pid, Signal, kill_process};
        let mut targets: Vec<(i32, u64)> = self.pids.clone();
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

/// The program's pid under the trampoline `leader`, from the name the trampoline gives itself.
#[cfg(unix)]
pub fn program_of(leader: i32) -> Option<i32> {
    let text = std::fs::read_to_string(format!("/proc/{leader}/stat")).ok()?;
    let name = &text[text.find('(')? + 1..text.rfind(')')?];
    match bma_proc::supervise::program_end(name)? {
        bma_proc::supervise::ProgramEnd::Running(pid) => Some(pid),
        _ => None,
    }
}

/// Waits for the program under `leader` to start, and returns its pid.
#[cfg(unix)]
pub async fn program_pid(leader: i32) -> i32 {
    let mut found = None;
    until(Duration::from_secs(10), || {
        found = program_of(leader);
        found.is_some()
    })
    .await;
    found.unwrap_or_else(|| panic!("no program under trampoline {leader}"))
}
