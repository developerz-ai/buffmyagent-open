//! Real children through `bma_proc`, and a count of processes read from `/proc` with this file's
//! own parser, never from what the helper believes (copied from `bma-proc`'s test support). A
//! [`Cleanup`] kills, on drop, only what its test started, by session and start time.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bma_broker::Needles;
use bma_proc::{ChildEnv, CommandSpec, Ladder, Program, Sandbox, Spawner, Stdin, WorkDir, probe};

/// A spawner on this crate's trampoline, with a short ladder.
pub fn spawner() -> Spawner {
    Spawner::new(PathBuf::from(env!("CARGO_BIN_EXE_bma-control-trampoline"))).with_ladder(Ladder {
        interrupt: Duration::from_millis(200),
        terminate: Duration::from_millis(200),
        kill: Duration::from_secs(1),
        last: Duration::from_secs(1),
    })
}

fn program(name: &str) -> Program {
    probe::find(name, &[PathBuf::from("/bin"), PathBuf::from("/usr/bin")]).unwrap()
}

/// A run of `sh -c <script>` in a fresh directory under `dir`.
pub fn sh(dir: &Path, name: &str, script: &str) -> CommandSpec {
    CommandSpec {
        program: program("sh"),
        args: vec![OsString::from("-c"), OsString::from(script)],
        env: ChildEnv::new().base("PATH", "/usr/bin:/bin").unwrap(),
        cwd: WorkDir::create(dir, name).unwrap(),
        stdin: Stdin::Null,
        sandbox: Sandbox::Off,
        proxy: None,
        redact: Needles::none(),
    }
}

/// `(pid, session, state, start)` of `pid`, parsed here.
pub fn stat(pid: i32) -> Option<(i32, i32, char, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = text.rsplit_once(')')?;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    Some((
        pid,
        fields[3].parse().ok()?,
        fields[0].chars().next()?,
        fields[19].parse().ok()?,
    ))
}

/// Running (not zombie) processes of session `session`, from `/proc`.
pub fn in_session(session: i32) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(stat)
        .filter(|(_, sid, state, _)| *sid == session && *state != 'Z' && *state != 'X')
        .map(|(pid, ..)| pid)
        .collect()
}

/// Every running process of these sessions.
pub fn alive(sessions: &[i32]) -> usize {
    sessions
        .iter()
        .map(|session| in_session(*session).len())
        .sum()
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

/// Kills, on drop, every running process of the sessions it was given.
#[derive(Default)]
pub struct Cleanup {
    sessions: Vec<i32>,
}

impl Cleanup {
    pub fn session(&mut self, session: i32) {
        self.sessions.push(session);
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        use rustix::process::{Pid, Signal, kill_process};
        for session in &self.sessions {
            for pid in in_session(*session) {
                if let (Some((.., start)), Some(id)) = (stat(pid), Pid::from_raw(pid))
                    && stat(pid).is_some_and(|(.., now)| now == start)
                {
                    let _ = kill_process(id, Signal::KILL);
                }
            }
        }
    }
}
