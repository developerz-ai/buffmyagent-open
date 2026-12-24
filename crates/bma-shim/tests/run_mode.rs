//! Run mode: a run's handle is admitted only from inside that run's session and process group,
//! by the daemon's own user, after its tree is attached and until it ends. The session is the
//! boundary: a group inside it may change. The shim in the run
//! relays lines and never sees the run's token; the daemon forwards with it.
//! (`bins/helper/tests/run_mode_token.rs` reads the shim process's memory and environment.)

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::process::Stdio;
use std::sync::Arc;

use bma_shim::run_gate::RunTree;
use bma_shim::run_mode::{OsProcesses, connect, own_session, own_uid, serve_run};
use bma_shim::{Fixed, Forwarder, Peer, Processes, RunHandles, Token};
use bma_types::Code;
use support::FakeApp;
use tokio::net::UnixListener;
use tokio::process::{Child, Command};

/// A run's leader as `bma-proc` starts it: in a session of its own. macOS ships no `setsid(1)`:
/// its Perl calls `setsid(2)` the same way, then becomes `sleep`.
fn spawn_run() -> Child {
    #[cfg(not(target_os = "macos"))]
    let mut command = Command::new("setsid");
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut perl = Command::new("perl");
        perl.args(["-MPOSIX", "-e", "POSIX::setsid() or die; exec @ARGV"]);
        perl
    };
    command
        .args(["sleep", "30"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

fn own_tree() -> RunTree {
    OsProcesses.tree_of(std::process::id() as i32).unwrap()
}

#[tokio::test]
async fn real_sessions_decide_and_an_exited_run_is_refused() {
    let (mut run_a, run_b) = (spawn_run(), spawn_run());
    let (pid_a, pid_b) = (run_a.id().unwrap() as i32, run_b.id().unwrap() as i32);
    let tree_a = RunTree {
        session: pid_a,
        group: pid_a,
    };
    // `setsid` makes itself the leader, then becomes `sleep`: wait for the first (macOS's Perl
    // takes far longer to get there than Linux's `setsid`), bounded.
    let leader = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while OsProcesses.tree_of(pid_a) != Some(tree_a) && tokio::time::Instant::now() < leader {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(OsProcesses.tree_of(pid_a), Some(tree_a));
    // No process outside run A's session can join its group: the OS refuses the move.
    let joined = Command::new("sleep").arg("1").process_group(pid_a).spawn();
    assert!(joined.is_err(), "setpgid across sessions is refused");

    let handles = RunHandles::new(own_uid(), own_session(), Arc::new(OsProcesses));
    let a = handles.issue("run-a").unwrap();
    handles.attach("run-a", tree_a).unwrap();
    let seen = |pid| {
        handles.observe(Peer {
            pid: Some(pid),
            uid: own_uid(),
        })
    };
    assert!(handles.admit(a.reveal(), seen(pid_a)).is_ok());
    let refused = handles.admit(a.reveal(), seen(pid_b)).unwrap_err();
    assert_eq!(refused, Code::HelperRunHandleRefused);
    let me = seen(std::process::id() as i32);
    let refused = handles.admit(a.reveal(), me).unwrap_err();
    assert_eq!(
        refused,
        Code::HelperRunHandleRefused,
        "the daemon's own user, outside the run"
    );
    run_a.kill().await.unwrap();
    run_a.wait().await.unwrap();
    let refused = handles.admit(a.reveal(), seen(pid_a)).unwrap_err();
    assert_eq!(refused, Code::HelperRunHandleRefused);
}

fn socket_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("bma-shim-{}-{name}.sock", std::process::id()))
}

/// A daemon on `path` serving one connection with the run's token. The receiver fires once the
/// connection's handle was admitted.
async fn daemon(
    path: &std::path::Path,
    handles: Arc<RunHandles>,
    fake: &FakeApp,
    token: &str,
) -> tokio::sync::oneshot::Receiver<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let app = fake.app();
    let token = Token::new(token.to_owned());
    let (admitted, on_admit) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let forwarder = Arc::new(Forwarder::new(app, Arc::new(Fixed::new(Some(token)))));
        let _ = serve_run(stream, &handles, |_| {
            let _ = admitted.send(());
            Some(forwarder)
        })
        .await;
    });
    on_admit
}

#[tokio::test]
async fn the_daemon_forwards_an_admitted_shims_lines_with_the_runs_token() {
    let fake = FakeApp::start().await;
    fake.accept("run-token-held-by-the-daemon");
    let path = socket_path("admitted");
    let handles = Arc::new(RunHandles::new(own_uid(), None, Arc::new(OsProcesses)));
    let handle = handles.issue("run-a").unwrap();
    // This test process plays the run: its own tree is the run's.
    handles.attach("run-a", own_tree()).unwrap();
    let _admitted = daemon(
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
    let other_run = spawn_run();
    let pid = other_run.id().unwrap() as i32;
    let handles = Arc::new(RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ));
    let handle = handles.issue("run-b").unwrap();
    handles
        .attach(
            "run-b",
            RunTree {
                session: pid,
                group: pid,
            },
        )
        .unwrap();
    let _admitted = daemon(&path, handles, &fake, "run-token").await;
    let mut output = Vec::new();
    let refused = connect(&path, handle.reveal(), &b""[..], &mut output).await;
    assert_eq!(refused.unwrap_err(), Code::HelperRunHandleRefused);
    assert!(output.is_empty());
    assert!(fake.requests("/mcp").is_empty());
}

#[tokio::test]
async fn when_the_run_ends_its_socket_closes_and_nothing_more_is_forwarded() {
    let fake = FakeApp::start().await;
    fake.accept("run-token-ending");
    let path = socket_path("ending");
    let handles = Arc::new(RunHandles::new(own_uid(), None, Arc::new(OsProcesses)));
    let handle = handles.issue("run-a").unwrap();
    handles.attach("run-a", own_tree()).unwrap();
    let on_admit = daemon(&path, handles.clone(), &fake, "run-token-ending").await;
    // The shim's stdin never closes: only the run's end can stop it.
    let (_held, input) = tokio::io::duplex(64);
    let mut output = Vec::new();
    let ender = handles.clone();
    // The run ends once its shim is admitted: ended any earlier, the shim would be refused.
    tokio::spawn(async move {
        if on_admit.await.is_ok() {
            ender.end("run-a");
        }
    });
    let joined = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connect(&path, handle.reveal(), input, &mut output),
    )
    .await;
    assert!(
        joined.unwrap().is_ok(),
        "the daemon closed the socket at the run's end"
    );
    assert!(fake.requests("/mcp").is_empty());
}

/// A real process in a session of its own is still below the one that started it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn what_is_above_a_process_is_read_across_sessions() {
    let mut run = spawn_run();
    let me = i32::try_from(std::process::id()).unwrap();
    let above = OsProcesses.above(run.id().unwrap() as i32).unwrap();
    assert_eq!(above.first(), Some(&me));
    assert_eq!(above[1..], OsProcesses.above(me).unwrap());
    let gone = run.id().unwrap() as i32;
    run.kill().await.unwrap();
    assert_eq!(OsProcesses.above(gone), None);
}
