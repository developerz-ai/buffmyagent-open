//! A fake cloud (REST on TLS, a device socket node) and the real `buffmyagent run` against it,
//! with enrolments seeded through `bma_daemon::install` and keys in the `keys.bin` fallback.
//! Directories live under the worktree's `tmp/06/`, short enough for a socket path.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::type_complexity
)]

pub mod cloud;
pub mod exec;
pub mod node;
pub mod pki;
pub mod seed;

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

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A scratch directory under the worktree's `tmp/06/`.
pub fn scratch() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tmp/06");
    // The separator keeps pid 12's directory 34 apart from pid 123's directory 4.
    let name = format!(
        "{}-{}",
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

    /// Starts `buffmyagent run` on this world, dumpable so a test can read its `/proc` entries.
    pub fn start(&self) -> Helper {
        self.start_with(true)
    }

    /// Starts `buffmyagent run`; `dumpable: false` is the production hardening.
    pub fn start_with(&self, dumpable: bool) -> Helper {
        let mut command = self.command(Path::new(env!("CARGO_BIN_EXE_buffmyagent")), &["run"]);
        if dumpable {
            command.env("BMA_TEST_KEEP_DUMPABLE", "1");
        }
        self.spawn(command)
    }

    /// `program` with `args`, on this world and with nothing else in its environment.
    pub fn command(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .args(args)
            .env("HOME", &self.dir)
            .env("BMA_CONFIG_DIR", self.config())
            .env("BMA_STATE_DIR", self.state())
            .env("BMA_DAEMON_SOCKET", self.socket())
            .env("BMA_ORIGIN", self.cloud.origin())
            .env("BMA_TEST_CA_PEM", self.dir.join("ca.pem"))
            .env("BMA_TEST_LINK", &self.node.link)
            .env("BMA_LOG", "debug")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Starts the daemon `command` runs, its log in a file of this world.
    pub fn spawn(&self, mut command: Command) -> Helper {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let stderr = std::fs::File::create(self.dir.join(format!("stderr-{n}.log"))).unwrap();
        Helper {
            child: command
                .stdout(Stdio::null())
                .stderr(stderr)
                .spawn()
                .unwrap(),
            socket: self.socket(),
        }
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
