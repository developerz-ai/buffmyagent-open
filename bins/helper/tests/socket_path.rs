//! `buffmyagent run` where its socket cannot be: it stops at once and says what is in the way and
//! what to do, instead of a code about the enrolment, which would send a person to enrol again.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// What `run` says with its state in `state` and its socket at `socket`; with none named, the
/// default is in `state`.
fn refusal(home: &Path, state: &Path, socket: Option<&Path>) -> String {
    let mut run = Command::new(env!("CARGO_BIN_EXE_buffmyagent"));
    run.arg("run")
        .env_clear()
        .env("HOME", home)
        .env("BMA_CONFIG_DIR", home.join("c"))
        .env("BMA_STATE_DIR", state);
    if let Some(socket) = socket {
        run.env("BMA_DAEMON_SOCKET", socket);
    }
    let output = run.output().unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("BMA_DAEMON_SOCKET"), "{said}");
    assert!(!said.contains("X_HELPER_ENROLMENT_INVALID"), "{said}");
    said
}

#[test]
fn run_says_that_the_path_of_its_socket_is_too_long() {
    let home = tempfile::tempdir().unwrap();
    // One the person named: the default is never too long (`tests/long_home.rs`).
    let socket = home.path().join("s".repeat(120)).join("daemon.sock");
    let bytes = socket.as_os_str().len();
    let said = refusal(home.path(), &home.path().join("s"), Some(&socket));
    assert!(said.contains(&format!("is {bytes} bytes long")), "{said}");
}

#[test]
fn run_says_that_others_can_change_the_folder_of_its_socket() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("s");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o770)).unwrap();
    let said = refusal(home.path(), &state, None);
    for part in [state.to_str().unwrap(), "rights 770", "chmod 700"] {
        assert!(said.contains(part), "{said}");
    }
}
