//! `stop-all`, `resume` and `logs` with no daemon running: the pause is stored and cleared in the
//! enrolment's state directory, and the log is read from its file. Made-up directories under
//! `<worktree>/tmp/14/`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use bma_cli::{Env, exit, run};

fn private(dir: &Path) {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .unwrap();
}

fn env() -> (tempfile::TempDir, Env) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/14");
    std::fs::create_dir_all(&root).unwrap();
    // The layout refuses a path with `..` in it.
    let root = root.canonicalize().unwrap();
    let dir = tempfile::Builder::new()
        .prefix("cli-")
        .tempdir_in(root)
        .unwrap();
    private(&dir.path().join("config/enrolments/acme"));
    private(&dir.path().join("state/acme"));
    let env = Env {
        origin: "https://app.example.com".into(),
        config_dir: dir.path().join("config"),
        state_dir: dir.path().join("state"),
        daemon_socket: dir.path().join("no-daemon.sock"),
        home: None,
        in_run: false,
    };
    (dir, env)
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

#[tokio::test]
async fn stop_all_pauses_offline_and_resume_clears_it() {
    let (_dir, env) = env();
    let paused = env.state_dir.join("acme/paused");
    assert_eq!(run(&args(&["stop-all"]), &env).await, exit::OK);
    assert!(!paused.exists(), "a stop-all without --pause paused");
    assert_eq!(
        run(&args(&["stop-all", "--pause", "--org", "acme"]), &env).await,
        exit::OK
    );
    let id = std::fs::read_to_string(&paused).unwrap();
    assert!(id.starts_with("local-"), "{id}");
    assert_eq!(
        run(&args(&["stop-all", "--org", "nobody"]), &env).await,
        exit::REFUSED
    );
    assert_eq!(
        run(&args(&["stop-all", "--everything"]), &env).await,
        exit::USAGE
    );
    assert_eq!(run(&args(&["resume", "--org"]), &env).await, exit::USAGE);
    // Lifting a pause widens what runs: a person says no, and it stays.
    let resume = bma_cli::cmd::resume::run_with;
    assert_eq!(
        resume(&["--org", "acme"], &env, &Answer(false)).await,
        exit::REFUSED
    );
    assert!(paused.exists(), "a refused resume cleared the pause");
    assert_eq!(
        resume(&["--org", "acme"], &env, &Answer(true)).await,
        exit::OK
    );
    assert!(!paused.exists());
}

/// A person at the machine who answers the same each time.
struct Answer(bool);

impl bma_cli::cmd::confirm::Confirm for Answer {
    fn confirm(&self, _what: &[String]) -> Result<(), bma_types::Code> {
        if self.0 {
            Ok(())
        } else {
            Err(bma_types::Code::HelperApprovalRefused)
        }
    }
}

#[tokio::test]
async fn logs_reads_the_enrolments_file_and_refuses_a_stranger() {
    let (_dir, env) = env();
    assert_eq!(
        run(&args(&["logs"]), &env).await,
        exit::OK,
        "no log yet is not an error"
    );
    private(&env.state_dir.join("acme/logs"));
    std::fs::write(
        env.state_dir.join("acme/logs/helper.log"),
        "{\"msg\":\"kill\"}\n",
    )
    .unwrap();
    assert_eq!(run(&args(&["logs", "--org", "acme"]), &env).await, exit::OK);
    assert_eq!(
        run(&args(&["logs", "--org", "nobody"]), &env).await,
        exit::REFUSED
    );
    assert_eq!(run(&args(&["logs", "--tail"]), &env).await, exit::USAGE);
}
