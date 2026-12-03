//! The daemon's half of run mode (slice step 6): [`RunHandles`] issues a handle per headless run
//! and admits it only from inside that run.
//!
//! A handle is 32 random bytes, good on the local socket only, for one run, until the run ends.
//! The same OS user is not enough, since every run is that user: the daemon reads the peer's
//! process id from the socket and admits the handle only if that process is in the process group
//! `bma-proc` recorded for the run at spawn. A handle from run B's tree, from an unrelated process
//! of the same user, from another user, or after the run ended is refused, all with one code.
//!
//! The run's agent token never leaves the daemon: the shim in the run's tree sends lines, the
//! daemon forwards them with the token it holds in memory ([`crate::serve`] over the socket).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_types::Code;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::oauth::random;

/// Who is at the other end of the socket, as the operating system reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The connecting process. `None` when the system did not say.
    pub pid: Option<i32>,
    /// Its user.
    pub uid: u32,
}

/// Reads a live process's group. A seam: the daemon asks the OS, tests a table.
pub trait Processes: Send + Sync {
    /// The process group of `pid`, `None` when there is no such process.
    fn group_of(&self, pid: i32) -> Option<i32>;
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
    group: i32,
    ended: watch::Sender<bool>,
}

/// The daemon's handles, by digest: the table never holds a handle itself.
pub struct RunHandles {
    runs: Mutex<HashMap<[u8; 32], Run>>,
    owner: u32,
    processes: Arc<dyn Processes>,
}

impl RunHandles {
    /// Handles for a daemon running as `owner`.
    pub fn new(owner: u32, processes: Arc<dyn Processes>) -> Self {
        Self {
            runs: Mutex::new(HashMap::new()),
            owner,
            processes,
        }
    }

    /// A new handle for run `id`, whose processes are in group `group`.
    pub fn issue(&self, id: &str, group: i32) -> Result<RunHandle, Code> {
        let bytes = Zeroizing::new(random::<32>()?);
        let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes));
        let (ended, _) = watch::channel(false);
        let run = Run {
            id: id.to_owned(),
            group,
            ended,
        };
        self.table()?.insert(Sha256::digest(*bytes).into(), run);
        Ok(RunHandle(text))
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

    /// Admits `handle` from `peer`, or refuses with [`Code::HelperRunHandleRefused`].
    pub fn admit(&self, handle: &str, peer: Peer) -> Result<Admitted, Code> {
        let refused = |why: &'static str| {
            tracing::info!(why, pid = peer.pid, "run handle refused");
            Code::HelperRunHandleRefused
        };
        if peer.uid != self.owner {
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
        let pid = peer.pid.ok_or_else(|| refused("no peer process id"))?;
        if self.processes.group_of(pid) != Some(run.group) {
            return Err(refused("outside the run's process group"));
        }
        Ok(Admitted {
            run: run.id.clone(),
            ended: run.ended.subscribe(),
        })
    }

    fn table(&self) -> Result<std::sync::MutexGuard<'_, HashMap<[u8; 32], Run>>, Code> {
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
