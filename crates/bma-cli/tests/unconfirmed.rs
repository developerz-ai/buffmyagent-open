//! A daemon that took the line and did not answer is not "not running": `stop-all` and `resume`
//! exit refused with "not confirmed" and leave the pause file alone. Only a socket that is not
//! there, or that nobody listens on, means the daemon is down.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use bma_cli::{Env, exit, run};
use tokio::io::AsyncBufReadExt;

fn env() -> (tempfile::TempDir, Env) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/b");
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let dir = tempfile::Builder::new()
        .prefix("ux-")
        .tempdir_in(root)
        .unwrap();
    for sub in ["config/enrolments/acme", "state/acme"] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir.path().join(sub))
            .unwrap();
    }
    let env = Env {
        origin: "https://app.example.com".into(),
        config_dir: dir.path().join("config"),
        state_dir: dir.path().join("state"),
        daemon_socket: dir.path().join("d.sock"),
        home: None,
        in_run: false,
    };
    (dir, env)
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

/// A socket that reads the control line and closes without a word.
fn silent_daemon(path: &Path) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut line = String::new();
            let _ = tokio::io::BufReader::new(stream).read_line(&mut line).await;
        }
    })
}

#[tokio::test]
async fn a_daemon_that_does_not_answer_is_not_read_as_stopped() {
    let (_dir, env) = env();
    let server = silent_daemon(&env.daemon_socket);
    let paused = env.state_dir.join("acme/paused");
    assert_eq!(
        run(&args(&["stop-all", "--pause"]), &env).await,
        exit::REFUSED
    );
    assert!(
        !paused.exists(),
        "a pause was written beside a running daemon"
    );
    std::fs::write(&paused, "local-1").unwrap();
    assert_eq!(run(&args(&["resume"]), &env).await, exit::REFUSED);
    assert!(
        paused.exists(),
        "the pause was cleared beside a running daemon"
    );
    server.abort();
}

#[tokio::test]
async fn no_socket_means_not_running() {
    let (_dir, env) = env();
    assert_eq!(run(&args(&["stop-all"]), &env).await, exit::OK);
    // A socket file nobody listens on: refused to connect, also down.
    drop(std::os::unix::net::UnixListener::bind(&env.daemon_socket).unwrap());
    assert_eq!(run(&args(&["stop-all", "--pause"]), &env).await, exit::OK);
    assert!(env.state_dir.join("acme/paused").exists());
}
