//! A daemon that runs and listens at another socket, as one started with other variables or by
//! another version of the helper does: no command calls it "not running", none writes beside it,
//! and `run` starts no second one. What tells is the state directory's lock, which every version
//! holds while it runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use std::os::unix::fs::DirBuilderExt;

use bma_cli::cmd::common::{ask_daemon, daemon_running, layout, unanswered};
use bma_cli::cmd::doctor;
use bma_cli::{Env, exit, run};
use bma_daemon::ipc::Unanswered;

fn env() -> (tempfile::TempDir, Env) {
    let dir = tempfile::tempdir().unwrap();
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

/// A person at the machine who says yes.
struct Yes;

impl bma_cli::cmd::confirm::Confirm for Yes {
    fn confirm(&self, _what: &[String]) -> Result<(), bma_types::Code> {
        Ok(())
    }
}

#[tokio::test]
async fn no_command_calls_it_stopped_or_writes_beside_it() {
    let (_dir, env) = env();
    let _daemon = layout(&env).lock().unwrap();
    assert_eq!(ask_daemon(&env, "status").await, Err(Unanswered::Elsewhere));
    let said = unanswered(&env, Unanswered::Elsewhere);
    for part in [
        env.daemon_socket.to_str().unwrap(),
        env.state_dir.to_str().unwrap(),
        "BMA_DAEMON_SOCKET",
        "XDG_RUNTIME_DIR",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert!(!said.contains("not running"), "{said}");
    assert!(daemon_running(&env).await);

    let paused = env.state_dir.join("acme/paused");
    assert_eq!(run(&args(&["stop-all"]), &env).await, exit::REFUSED);
    assert_eq!(
        run(&args(&["stop-all", "--pause"]), &env).await,
        exit::REFUSED
    );
    assert!(!paused.exists(), "a pause was written beside a daemon");
    std::fs::write(&paused, "local-1").unwrap();
    let resumed = bma_cli::cmd::resume::run_with(&[], &env, &Yes).await;
    assert_eq!(resumed, exit::REFUSED);
    assert!(paused.exists(), "a pause was cleared beside a daemon");

    // Nor is a person told to repair or enrol again: the daemon holds the files.
    let lines = doctor::lines(&env).await.join("\n");
    assert!(lines.contains("daemon not asked"), "{lines}");
    for wrong in ["not running", "repair", "unenroll"] {
        assert!(!lines.contains(wrong), "{lines}");
    }
}

#[tokio::test]
async fn once_it_ended_the_commands_work_on_the_files() {
    let (_dir, env) = env();
    drop(layout(&env).lock().unwrap());
    assert!(!daemon_running(&env).await);
    assert_eq!(run(&args(&["stop-all", "--pause"]), &env).await, exit::OK);
    assert!(env.state_dir.join("acme/paused").exists());
}
