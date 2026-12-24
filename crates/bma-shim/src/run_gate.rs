//! The daemon's half of run mode (slice step 6): [`RunHandles`] issues a handle per headless run
//! and admits it only from inside that run.
//!
//! A handle is 32 random bytes, good on the local socket only, for one run, until the run ends.
//! The same OS user is not enough, since every run is that user. The run's tree is its session
//! and process group ([`RunTree`]): `bma-proc` starts each run with `setsid()`, so the run is the
//! only member of its session, and a process outside it cannot join its group (`setpgid` never
//! crosses a session). The daemon reads the peer from the socket the moment it accepts it, and
//! admits the handle only from a process of the daemon's user inside the run's session and group.
//! A handle from run B's tree, from an unrelated process, from another user, before the run's
//! tree is attached, or after the run ended is refused, all with one code.
//!
//! The run's agent token never leaves the daemon: the shim in the run's tree sends lines, the
//! daemon forwards them with the token it holds in memory ([`crate::serve`] over the socket).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_types::Code;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::oauth::random;

/// A run's processes: its session and its process group, as `bma-proc` started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunTree {
    /// The session id: the run's leader, started with `setsid()`.
    pub session: i32,
    /// The process group id.
    pub group: i32,
}

/// Who is at the other end of the socket, as the operating system reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The connecting process. `None` when the system did not say.
    pub pid: Option<i32>,
    /// Its user.
    pub uid: u32,
}

/// A peer with its tree, read once when the daemon accepted the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Its user.
    pub uid: u32,
    /// Its session and group then; `None` when it had none to read (gone, or no pid).
    pub tree: Option<RunTree>,
    /// A started run's leader, or the daemon itself, was above it then; also when what is above
    /// it could not be read.
    pub below_a_run: bool,
}

/// Reads a live process's session and group. A seam: the daemon asks the OS, tests a table.
pub trait Processes: Send + Sync {
    /// The tree of `pid`, `None` when there is no such process.
    fn tree_of(&self, pid: i32) -> Option<RunTree>;

    /// The processes above `pid`, its parent first, as far as they are shown: `None` when `pid`
    /// is gone or too deep to tell. Empty on a system where a run's processes do not stay below
    /// its leader (Linux keeps them there, `bma-proc`'s trampoline).
    fn above(&self, _pid: i32) -> Option<Vec<i32>> {
        Some(Vec::new())
    }
}

/// A handle as text, for the run's command line. Prints as a placeholder.
pub struct RunHandle(Zeroizing<String>);

impl RunHandle {
    /// The text the run passes as `mcp --run <handle>`.
    #[must_use]
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RunHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RunHandle(<redacted>)")
    }
}

/// A run admitted on a socket: its id, and a signal that flips when the run ends.
#[derive(Debug)]
pub struct Admitted {
    /// The run's id, as the daemon issued it.
    pub run: String,
    /// Becomes `true` when [`RunHandles::end`] is called for the run.
    pub ended: watch::Receiver<bool>,
}

struct Run {
    id: String,
    tree: Option<RunTree>,
    ended: watch::Sender<bool>,
}

/// The daemon's handles, by digest: the table never holds a handle itself.
pub struct RunHandles {
    runs: Mutex<HashMap<[u8; 32], Run>>,
    owner: u32,
    daemon_session: Option<i32>,
    /// The daemon's own pid: whatever it started, and whatever that left behind, is below it.
    daemon: Option<i32>,
    processes: Arc<dyn Processes>,
}

impl RunHandles {
    /// Handles for a daemon running as `owner` in session `daemon_session` (`getsid(0)`). A run
    /// that does not lead its own session is refused: it was not started with `setsid()`, and any
    /// sibling could join it. `None` skips that check, and takes this process for no daemon, only
    /// where the caller itself plays the run (tests); two runs in one session are refused either
    /// way.
    pub fn new(owner: u32, daemon_session: Option<i32>, processes: Arc<dyn Processes>) -> Self {
        Self {
            runs: Mutex::new(HashMap::new()),
            owner,
            daemon_session,
            daemon: daemon_session.and_then(|_| i32::try_from(std::process::id()).ok()),
            processes,
        }
    }

    /// A new handle for run `id`, before its processes exist: it goes on the run's command line.
    /// Refused until [`RunHandles::attach`] names the run's tree.
    pub fn issue(&self, id: &str) -> Result<RunHandle, Code> {
        let bytes = Zeroizing::new(random::<32>()?);
        let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes));
        let (ended, _) = watch::channel(false);
        let run = Run {
            id: id.to_owned(),
            tree: None,
            ended,
        };
        self.table()?.insert(Sha256::digest(*bytes).into(), run);
        Ok(RunHandle(text))
    }

    /// Records run `id`'s tree once `bma-proc` started it. Set once: a second call is refused.
    /// One run, one session: the run's leader called `setsid()` (its session id is its group id,
    /// and it is not the daemon's session), and no other run holds that session.
    pub fn attach(&self, id: &str, tree: RunTree) -> Result<(), Code> {
        let leads = tree.session == tree.group && Some(tree.session) != self.daemon_session;
        if self.daemon_session.is_some() && !leads {
            tracing::warn!("a run that does not lead its own session was not started with setsid");
            return Err(Code::HelperRunHandleRefused);
        }
        let mut runs = self.table()?;
        if runs
            .values()
            .any(|run| run.tree.is_some_and(|held| held.session == tree.session))
        {
            tracing::warn!("two runs in one session");
            return Err(Code::HelperRunHandleRefused);
        }
        let run = runs
            .values_mut()
            .find(|run| run.id == id && run.tree.is_none())
            .ok_or(Code::HelperRunHandleRefused)?;
        run.tree = Some(tree);
        Ok(())
    }

    /// Ends run `id`: its handle is refused from now on, and admitted sockets are told.
    pub fn end(&self, id: &str) {
        if let Ok(mut runs) = self.table() {
            runs.retain(|_, run| {
                let keep = run.id != id;
                if !keep {
                    let _ = run.ended.send(true);
                }
                keep
            });
        }
    }

    /// Reads `peer`'s tree now. The daemon calls it the moment it accepts a socket, before the
    /// handshake, so the process it reads is the one that connected.
    #[must_use]
    pub fn observe(&self, peer: Peer) -> Seen {
        Seen {
            uid: peer.uid,
            tree: peer.pid.and_then(|pid| self.processes.tree_of(pid)),
            below_a_run: peer.pid.is_none_or(|pid| self.below_a_run(pid)),
        }
    }

    fn below_a_run(&self, pid: i32) -> bool {
        let Some(above) = self.processes.above(pid) else {
            return true;
        };
        let leads = |pid: &i32| Some(*pid) == self.daemon || self.holds_session(*pid);
        above.iter().any(leads)
    }

    /// A started run has `session`, which is its leader's pid. A table that cannot be read: yes.
    fn holds_session(&self, session: i32) -> bool {
        self.table().map_or(true, |runs| {
            runs.values()
                .any(|run| run.tree.is_some_and(|held| held.session == session))
        })
    }

    /// `seen` is inside a run this daemon holds: its session is the session of a started run, or
    /// it left that session (`setsid()`) and is still below the run's leader or the daemon.
    /// A peer whose tree could not be read (gone, or no pid) counts as inside: a command that
    /// widens what may run is refused when nothing proves the asker is outside every run.
    #[must_use]
    pub fn inside_a_run(&self, seen: Seen) -> bool {
        let Some(tree) = seen.tree else {
            return true;
        };
        seen.below_a_run || self.holds_session(tree.session)
    }

    /// Admits `handle` from `seen`, or refuses with [`Code::HelperRunHandleRefused`].
    pub fn admit(&self, handle: &str, seen: Seen) -> Result<Admitted, Code> {
        let refused = |why: &'static str| {
            tracing::info!(why, "run handle refused");
            Code::HelperRunHandleRefused
        };
        if seen.uid != self.owner {
            return Err(refused("another user"));
        }
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(handle.as_bytes())
                .map_err(|_| refused("not a handle"))?,
        );
        if bytes.len() != 32 {
            return Err(refused("not a handle"));
        }
        let digest: [u8; 32] = Sha256::digest(&*bytes).into();
        let runs = self.table()?;
        let run = runs
            .get(&digest)
            .ok_or_else(|| refused("unknown or ended"))?;
        let tree = run.tree.ok_or_else(|| refused("the run has not started"))?;
        // The session is the boundary: nothing outside it can enter. A group inside it may change
        // (a shell with job control moves its children), so the group is not compared.
        if seen.tree.map(|seen| seen.session) != Some(tree.session) {
            return Err(refused("outside the run's session"));
        }
        Ok(Admitted {
            run: run.id.clone(),
            ended: run.ended.subscribe(),
        })
    }

    fn table(&self) -> Result<MutexGuard<'_, HashMap<[u8; 32], Run>>, Code> {
        self.runs.lock().map_err(|_| Code::HelperRunHandleRefused)
    }
}

/// The handshake a shim sends first on the socket.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Hello {
    /// The handle from `--run`.
    pub run_handle: String,
}

/// The daemon's answer to [`Hello`].
#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq, Eq)]
pub struct Welcome {
    /// Admitted.
    pub ok: bool,
    /// The refusal, when not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Code>,
}

/// The longest handshake line either side reads.
pub const MAX_HELLO: usize = 512;
