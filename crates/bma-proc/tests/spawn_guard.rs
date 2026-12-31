//! The working directory between lookup and spawn: a binding swapped for a link on disk by
//! another process is refused before anything starts, and the trampoline itself refuses a
//! directory that resolves elsewhere after its `chdir`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::ffi::OsString;
use std::time::Duration;

use bma_proc::{Forbidden, Workspaces, trampoline};
use bma_types::{Code, ProjectRef};
use support::{program, scratch, sh, spawner};

#[tokio::test(flavor = "multi_thread")]
async fn a_binding_swapped_between_lookup_and_spawn_starts_nothing() {
    let dir = scratch();
    let root = dir.path();
    let (config, state, app) = (root.join("config"), root.join("state"), root.join("app"));
    for path in [&config, &state, &app] {
        std::fs::create_dir_all(path).unwrap();
    }
    let workspaces = Workspaces::open(&config, Forbidden::new(None, &config, &state));
    let project: ProjectRef = "acme/app".parse().unwrap();
    workspaces.add(&project, &app, None).unwrap();
    let cwd = workspaces.lookup(&project).unwrap();

    // Another process swaps the bound directory for a link to the state directory.
    std::fs::rename(&app, root.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(&state, &app).unwrap();

    let marker = root.join("started");
    let mut spec = sh(root, "unused", &format!("touch {}", marker.display()));
    spec.cwd = cwd;
    assert_eq!(
        spawner().spawn("swapped", spec).err(),
        Some(Code::HelperPathRefused)
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!marker.exists());
}

#[test]
fn the_trampoline_refuses_a_directory_that_is_not_what_it_was_told() {
    let dir = scratch();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    let link = real.join("link");
    std::os::unix::fs::symlink("/", &link).unwrap();
    let marker = real.join("started");
    let sh = program("sh");
    for cwd in [link.clone(), real.join("a/../"), real.join("missing")] {
        let status = std::process::Command::new(support::trampoline())
            .env_clear()
            .args([
                OsString::from(trampoline::COMMAND),
                "--helper".into(),
                std::process::id().to_string().into(),
                "--cwd".into(),
                cwd.clone().into(),
                "--sandbox".into(),
                "off".into(),
                "--".into(),
                sh.path().into(),
                "-c".into(),
                format!("touch {}", marker.display()).into(),
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(
            status.status.code(),
            Some(trampoline::REFUSED),
            "{}",
            cwd.display()
        );
        let said = String::from_utf8_lossy(&status.stderr);
        assert!(
            !said.contains(&*cwd.to_string_lossy()),
            "the path was echoed"
        );
    }
    assert!(!marker.exists());
}

#[test]
fn the_trampoline_runs_the_program_in_a_new_session_in_the_directory() {
    let dir = scratch();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    let child = std::process::Command::new(support::trampoline())
        .env_clear()
        .args([
            OsString::from(trampoline::COMMAND),
            "--helper".into(),
            std::process::id().to_string().into(),
            "--cwd".into(),
            real.clone().into(),
            "--sandbox".into(),
            "off".into(),
            "--".into(),
            program("sh").path().into(),
            "-c".into(),
            "echo $$ $(cut -d' ' -f6 /proc/$$/stat); pwd".into(),
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let trampoline = child.id().to_string();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines = text.lines();
    let ids: Vec<&str> = lines.next().unwrap().split(' ').collect();
    assert_eq!(
        ids[1], trampoline,
        "the program is in the session its trampoline leads"
    );
    assert_ne!(ids[0], trampoline, "the program is the trampoline's child");
    assert_eq!(lines.next().unwrap(), real.to_str().unwrap());
}

/// It watches that process, and its run ends with it. With another one it would never end, or at once.
#[test]
fn the_trampoline_starts_nothing_for_a_helper_that_is_not_its_parent() {
    let dir = scratch();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    let marker = real.join("started");
    let mut other = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .unwrap();
    let mut cleanup = support::Cleanup::default();
    cleanup.pid(other.id().try_into().unwrap());
    let ended = i32::MAX.to_string();
    for helper in [other.id().to_string(), ended] {
        let output = std::process::Command::new(support::trampoline())
            .env_clear()
            .args([trampoline::COMMAND, "--helper", &helper, "--cwd"])
            .arg(&real)
            .args(["--sandbox", "off", "--"])
            .arg(program("touch").path())
            .arg(&marker)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(trampoline::REFUSED), "{helper}");
        assert!(!marker.exists(), "{helper}");
    }
    other.kill().unwrap();
    other.wait().unwrap();
}
