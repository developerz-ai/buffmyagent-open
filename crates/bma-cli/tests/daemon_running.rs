//! `daemon_running` says no only when nothing can be running: no socket, or nobody listening.
//! A socket that accepts and answers nothing may be a daemon that is busy or stuck, and a command
//! that must not run beside one refuses then too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use bma_cli::Env;
use bma_cli::cmd::common::daemon_running;

fn env(dir: &std::path::Path) -> Env {
    Env {
        origin: "https://app.example.com".into(),
        config_dir: dir.join("c"),
        state_dir: dir.join("s"),
        daemon_socket: dir.join("d.sock"),
        home: None,
        in_run: false,
    }
}

#[tokio::test]
async fn only_a_missing_or_refused_socket_reads_as_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let env = env(dir.path());
    assert!(!daemon_running(&env).await, "no socket");
    // A socket file nobody listens on: refused.
    drop(std::os::unix::net::UnixListener::bind(&env.daemon_socket).unwrap());
    assert!(!daemon_running(&env).await, "nobody listens");
    std::fs::remove_file(&env.daemon_socket).unwrap();
    // Something listens and hangs up without an answer: a daemon may be there.
    let listener = tokio::net::UnixListener::bind(&env.daemon_socket).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    assert!(
        daemon_running(&env).await,
        "an unanswered socket read as no daemon"
    );
}
