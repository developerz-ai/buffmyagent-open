//! The result handle store's local bounds come from `BMA_HANDLE_*`: a value out of range refuses
//! to start rather than opening a store with a bound the helper does not support.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

fn version(vars: &[(&str, &str)]) -> std::process::Output {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("handle-settings");
    let mut command = Command::new(env!("CARGO_BIN_EXE_buffmyagent"));
    command
        .arg("version")
        .env_clear()
        .env("BMA_STATE_DIR", dir.join("state"))
        .env("BMA_CONFIG_DIR", dir.join("config"));
    for (name, value) in vars {
        command.env(name, value);
    }
    command.output().unwrap()
}

#[test]
fn an_out_of_range_handle_setting_refuses_to_start_and_a_valid_one_starts() {
    for bad in [
        ("BMA_HANDLE_TTL_SECONDS", "5"),
        ("BMA_HANDLE_ENROLMENT_MIB", "not-a-number"),
        ("BMA_HANDLE_MAX_MIB", "4096"),
    ] {
        let output = version(&[bad]);
        assert_eq!(output.status.code(), Some(1), "{bad:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("X_HELPER_ENROLMENT_INVALID"), "{stderr}");
    }
    let output = version(&[
        ("BMA_HANDLE_TTL_SECONDS", "3600"),
        ("BMA_HANDLE_ENROLMENT_MIB", "128"),
        ("BMA_HANDLE_MAX_MIB", "64"),
    ]);
    assert!(output.status.success());
}
