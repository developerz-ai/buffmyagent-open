//! `buffmyagent run` where its socket cannot be: it stops at once and says what is in the way and
//! what to do, instead of a code about the enrolment, which would send a person to enrol again.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// What `run` says with its state in `state` and no socket named: the default is in there.
fn refusal(home: &Path, state: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_buffmyagent"))
        .arg("run")
        .env_clear()
        .env("HOME", home)
        .env("BMA_CONFIG_DIR", home.join("c"))
        .env("BMA_STATE_DIR", state)
        .output()
        .unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains("BMA_DAEMON_SOCKET"), "{said}");
    assert!(!said.contains("X_HELPER_ENROLMENT_INVALID"), "{said}");
    said
}

#[test]
fn run_says_that_the_path_of_its_socket_is_too_long() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("s".repeat(120));
    let bytes = state.join("daemon.sock").as_os_str().len();
    let said = refusal(home.path(), &state);
    assert!(said.contains(&format!("is {bytes} bytes long")), "{said}");
}

#[test]
fn run_says_that_others_can_change_the_folder_of_its_socket() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("s");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o770)).unwrap();
    let said = refusal(home.path(), &state);
    for part in [state.to_str().unwrap(), "rights 770", "chmod 700"] {
        assert!(said.contains(part), "{said}");
    }
}
