//! A run's environment is built from nothing: no variable of the daemon reaches it, and a token
//! the daemon holds in memory is in neither its `environ` nor its `cmdline`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::time::Duration;

use bma_broker::{Needles, SecretBytes};
use bma_proc::{ChildEnv, CommandSpec, Sandbox, Stdin, WorkDir};
use support::{Cleanup, program, scratch, spawner, until};

fn names(environ: &[u8]) -> BTreeSet<String> {
    environ
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let text = String::from_utf8_lossy(entry);
            Some(text.split_once('=')?.0.to_owned())
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_child_sees_no_daemon_variable_and_no_token() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    // A token the daemon holds: in its memory, in a needle set, never handed to the child.
    let token = format!("bma-test-token-{}-{}", std::process::id(), "q7w8e9r0t1y2");
    let secret = SecretBytes::new(token.clone().into_bytes());
    let (needles, _) = Needles::build(&[&secret], &[]).unwrap();
    let env = ChildEnv::new()
        .base("PATH", "/usr/bin:/bin")
        .unwrap()
        .base("HOME", dir.path())
        .unwrap()
        .base("LC_ALL", "C")
        .unwrap()
        .listed("EDITOR", "vi")
        .unwrap();
    let spec = CommandSpec {
        program: program("sleep"),
        args: vec![OsString::from("600")],
        env,
        cwd: WorkDir::create(dir.path(), "w").unwrap(),
        stdin: Stdin::Null,
        sandbox: Sandbox::Off,
        proxy: None,
        redact: needles,
    };
    let child = spawner().spawn("env", spec).unwrap();
    cleanup.session(child.pid());
    let program = support::program_pid(child.pid()).await;
    let cmdline = format!("/proc/{program}/cmdline");
    // Wait for the program to have started (its own argv, not an empty read mid-exec).
    assert!(
        until(Duration::from_secs(5), || {
            // Exactly the program's argv: not the trampoline's, not an empty read mid-exec.
            std::fs::read(&cmdline).is_ok_and(|bytes| bytes.ends_with(b"\x00600\x00"))
                && !std::fs::read(&cmdline)
                    .is_ok_and(|bytes| contains(&bytes, b"__bma-run-trampoline"))
        })
        .await
    );
    let environ = std::fs::read(format!("/proc/{program}/environ")).unwrap();
    let args = std::fs::read(&cmdline).unwrap();

    let expected: BTreeSet<String> = ["PATH", "HOME", "LC_ALL", "EDITOR"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(names(&environ), expected);
    let own = names(&std::fs::read("/proc/self/environ").unwrap());
    let leaked: Vec<_> = names(&environ)
        .difference(&expected)
        .chain(
            own.difference(&expected)
                .filter(|name| names(&environ).contains(*name)),
        )
        .cloned()
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
    assert!(!contains(&environ, token.as_bytes()));
    assert!(!contains(&args, token.as_bytes()));
    assert!(!contains(&environ, b"CARGO"));
    child.stop(bma_proc::StopMode::Kill).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_run_handle_is_the_only_variable_of_ours() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let mut spec = support::sh(dir.path(), "w", "env; echo end-of-env; exec sleep 600");
    spec.env.run_handle("handle-text-for-test").unwrap();
    let child = spawner().spawn("handle-env", spec).unwrap();
    cleanup.session(child.pid());
    let mut lines = child.lines().unwrap();
    let mut seen = Vec::new();
    while let Ok(Some(bma_proc::Output::Line { bytes, .. })) =
        tokio::time::timeout(Duration::from_secs(5), lines.next()).await
    {
        let line = String::from_utf8_lossy(&bytes).into_owned();
        if line == "end-of-env" {
            break;
        }
        seen.push(line);
    }
    let ours: Vec<_> = seen
        .iter()
        .filter(|line| line.starts_with("BMA_"))
        .collect();
    assert_eq!(ours, ["BMA_RUN_HANDLE=handle-text-for-test"]);
    child.stop(bma_proc::StopMode::Kill).await;
}
