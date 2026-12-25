//! The fake cloud of `bins/helper/tests/support` (its files, read in place, not copied), the
//! real binary under the name this package builds it as, and what the attacks measure: accepts
//! on a listener and the daemon's own sockets. Directories live under the worktree's `tmp/18/`.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::type_complexity
)]

#[path = "../../../../bins/helper/tests/support/cloud.rs"]
pub mod cloud;
#[path = "../../../../bins/helper/tests/support/exec.rs"]
pub mod exec;
#[path = "../../../../bins/helper/tests/support/node.rs"]
pub mod node;
#[path = "../../../../bins/helper/tests/support/pki.rs"]
pub mod pki;
#[path = "../../../../bins/helper/tests/support/seed.rs"]
pub mod seed;

pub mod attack;
pub mod watch;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::process::{Child, Command};

use cloud::Cloud;
use node::Node;
use pki::Pki;

pub const ORG_A: &str = "0192f0c0-1111-7000-8000-00000000000a";
pub const ORG_B: &str = "0192f0c0-1111-7000-8000-00000000000b";

/// The real helper.
pub const BIN: &str = env!("CARGO_BIN_EXE_buffmyagent-redteam");

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A scratch directory under the worktree's `tmp/18/`.
pub fn scratch() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tmp/18");
    let name = format!(
        "{}{}",
        std::process::id() % 10_000,
        NEXT.fetch_add(1, Ordering::SeqCst)
    );
    let dir = root.join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// The fake cloud and the directories of one helper.
pub struct World {
    pub dir: PathBuf,
    /// The daemon's socket is in the system's temporary folder: its path is short, wherever this
    /// repository is.
    run: tempfile::TempDir,
    pub pki: Pki,
    pub cloud: Cloud,
    pub node: Node,
}

impl World {
    pub async fn new() -> Self {
        let pki = Pki::new();
        let cloud = Cloud::start(&pki).await;
        let node = Node::listen().await;
        let dir = scratch();
        std::fs::write(dir.join("ca.pem"), pki.pem()).unwrap();
        Self {
            dir,
            run: tempfile::tempdir().unwrap(),
            pki,
            cloud,
            node,
        }
    }

    pub fn config(&self) -> PathBuf {
        self.dir.join("c")
    }

    pub fn state(&self) -> PathBuf {
        self.dir.join("s")
    }

    pub fn socket(&self) -> PathBuf {
        // In a folder the daemon makes itself, open to its own user only: it refuses any other.
        self.run.path().join("r/d.sock")
    }

    /// The enrolment directory of `slug`.
    pub fn enrolment(&self, slug: &str) -> PathBuf {
        self.config().join("enrolments").join(slug)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.dir)
            .env("BMA_CONFIG_DIR", self.config())
            .env("BMA_STATE_DIR", self.state())
            .env("BMA_DAEMON_SOCKET", self.socket())
            .env("BMA_ORIGIN", self.cloud.origin())
            .env("BMA_TEST_CA_PEM", self.dir.join("ca.pem"))
            .env("BMA_TEST_LINK", &self.node.link)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Starts `buffmyagent run` on this world.
    pub fn start(&self) -> Helper {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let stderr = std::fs::File::create(self.dir.join(format!("stderr-{n}.log"))).unwrap();
        let child = self
            .command(&["run"])
            .env("BMA_LOG", "debug")
            // The cases count the daemon's sockets from `/proc/<pid>/fd`: a debug build keeps
            // the process dumpable for that (`PR_SET_DUMPABLE` 0 otherwise hides them).
            .env("BMA_TEST_KEEP_DUMPABLE", "1")
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap();
        Helper {
            child,
            socket: self.socket(),
        }
    }

    /// Runs one command of the binary at the machine (`local add`, `egress grants on`): its exit
    /// status and stdout.
    pub async fn cli(&self, args: &[&str]) -> (i32, String) {
        let output = self
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }
}

/// The running daemon.
pub struct Helper {
    pub child: Child,
    pub socket: PathBuf,
}

impl Helper {
    pub fn pid(&self) -> u32 {
        self.child.id().unwrap()
    }

    /// One control line, retried while the socket comes up (at most 10 s).
    pub async fn ask(&self, cmd: &str) -> serde_json::Value {
        for _ in 0..100 {
            if let Ok(answer) = bma_daemon::ipc::ask(&self.socket, cmd).await {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the daemon's socket did not answer {cmd}");
    }

    /// Asks the daemon to stop and waits for its exit status.
    pub async fn stop(mut self) -> std::process::ExitStatus {
        let _ = self.ask("stop").await;
        tokio::time::timeout(Duration::from_secs(40), self.child.wait())
            .await
            .expect("the daemon did not exit within 40 s")
            .unwrap()
    }
}

/// The bytes of `path`, or `None` when it is missing.
pub fn bytes(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}
