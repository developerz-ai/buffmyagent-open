//! Run mode: a run's handle is admitted only from inside that run's process group, by the
//! daemon's own user, until the run ends. The shim in the run relays lines and never sees the
//! run's token; the daemon forwards with it. (`bins/helper/tests/run_mode_token.rs` reads the
//! shim process's memory and environment for the token.)

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use bma_shim::run_mode::{OsProcesses, connect, own_uid, serve_run};
use bma_shim::{Fixed, Forwarder, Peer, Processes, RunHandles, Token};
use bma_types::Code;
use support::FakeApp;
use tokio::net::UnixListener;
use tokio::process::{Child, Command};

/// A process table a test writes.
#[derive(Default)]
struct Table(Mutex<HashMap<i32, i32>>);

impl Processes for Table {
    fn group_of(&self, pid: i32) -> Option<i32> {
        self.0.lock().unwrap().get(&pid).copied()
    }
}

const ME: u32 = 1000;

#[test]
fn a_handle_is_admitted_only_from_its_own_runs_group_by_the_owner_until_it_ends() {
    let table = Arc::new(Table::default());
    table
        .0
        .lock()
        .unwrap()
        .extend([(101, 100), (201, 200), (301, 300)]);
    let handles = RunHandles::new(ME, table.clone());
    let a = handles.issue("run-a", 100).unwrap();
    let _b = handles.issue("run-b", 200).unwrap();
    let from = |pid, uid| Peer {
        pid: Some(pid),
        uid,
    };

    assert_eq!(
        handles.admit(a.reveal(), from(101, ME)).unwrap().run,
        "run-a"
    );
    for (peer, case) in [
        (from(201, ME), "a process started for run B"),
        (from(301, ME), "an unrelated process of the same user"),
        (from(101, ME + 1), "another user"),
        (Peer { pid: None, uid: ME }, "no peer process id"),
        (from(999, ME), "a process that is gone"),
    ] {
        assert_eq!(
            handles.admit(a.reveal(), peer).unwrap_err(),
            Code::HelperRunHandleRefused,
            "{case}"
        );
    }
    for garbage in ["", "not base64 !", "AAAA", &"A".repeat(43)] {
        assert_eq!(
            handles.admit(garbage, from(101, ME)).unwrap_err(),
            Code::HelperRunHandleRefused
        );
    }
    let mut admitted = handles.admit(a.reveal(), from(101, ME)).unwrap();
    handles.end("run-a");
    assert!(
        *admitted.ended.borrow_and_update(),
        "an admitted socket hears the end"
    );
    assert_eq!(
        handles.admit(a.reveal(), from(101, ME)).unwrap_err(),
        Code::HelperRunHandleRefused
    );
    assert_eq!(format!("{a:?}"), "RunHandle(<redacted>)");
}

fn spawn_group() -> Child {
    Command::new("sleep")
        .arg("30")
        .process_group(0)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

#[tokio::test]
async fn real_process_groups_decide_and_an_exited_run_is_refused() {
    let (mut run_a, run_b) = (spawn_group(), spawn_group());
    let (pid_a, pid_b) = (run_a.id().unwrap() as i32, run_b.id().unwrap() as i32);
    let processes = Arc::new(OsProcesses);
    assert_eq!(processes.group_of(pid_a), Some(pid_a));
    let handles = RunHandles::new(own_uid(), processes.clone());
    let a = handles.issue("run-a", pid_a).unwrap();
    let peer = |pid| Peer {
        pid: Some(pid),
        uid: own_uid(),
    };
    assert!(handles.admit(a.reveal(), peer(pid_a)).is_ok());
    assert_eq!(
        handles.admit(a.reveal(), peer(pid_b)).unwrap_err(),
        Code::HelperRunHandleRefused
    );
    assert_eq!(
        handles
            .admit(a.reveal(), peer(std::process::id() as i32))
            .unwrap_err(),
        Code::HelperRunHandleRefused,
        "the daemon's own user, outside the run"
    );
    run_a.kill().await.unwrap();
    run_a.wait().await.unwrap();
    assert_eq!(
        handles.admit(a.reveal(), peer(pid_a)).unwrap_err(),
        Code::HelperRunHandleRefused
    );
}

fn socket_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("bma-shim-{}-{name}.sock", std::process::id()))
}

/// A daemon on `path` serving one connection with the run's token.
async fn daemon(path: &std::path::Path, handles: Arc<RunHandles>, fake: &FakeApp, token: &str) {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let app = fake.app();
    let token = Token::new(token.to_owned());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let forwarder = Arc::new(Forwarder::new(app, Arc::new(Fixed::new(Some(token)))));
        let _ = serve_run(stream, &handles, |_| Some(forwarder)).await;
    });
}

#[tokio::test]
async fn the_daemon_forwards_an_admitted_shims_lines_with_the_runs_token() {
    let fake = FakeApp::start().await;
    fake.accept("run-token-held-by-the-daemon");
    let path = socket_path("admitted");
    let own_group = rustix::process::getpgid(None)
        .unwrap()
        .as_raw_nonzero()
        .get();
    let handles = Arc::new(RunHandles::new(own_uid(), Arc::new(OsProcesses)));
    let handle = handles.issue("run-a", own_group).unwrap();
    daemon(
        &path,
        handles.clone(),
        &fake,
        "run-token-held-by-the-daemon",
    )
    .await;

    let input = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
    let mut output = Vec::new();
    connect(&path, handle.reveal(), &input[..], &mut output)
        .await
        .unwrap();
    let line: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(line["result"]["tools"].as_array().unwrap().len(), 6);
    let seen = fake.requests("/mcp");
    assert_eq!(seen[0].bearer(), Some("run-token-held-by-the-daemon"));
}

#[tokio::test]
async fn a_shim_outside_the_run_is_refused_on_the_socket() {
    let fake = FakeApp::start().await;
    let path = socket_path("refused");
    let other_run = spawn_group();
    let handles = Arc::new(RunHandles::new(own_uid(), Arc::new(OsProcesses)));
    let handle = handles
        .issue("run-b", other_run.id().unwrap() as i32)
        .unwrap();
    daemon(&path, handles, &fake, "run-token").await;
    let mut output = Vec::new();
    let refused = connect(&path, handle.reveal(), &b""[..], &mut output).await;
    assert_eq!(refused.unwrap_err(), Code::HelperRunHandleRefused);
    assert!(output.is_empty());
    assert!(fake.requests("/mcp").is_empty());
}
