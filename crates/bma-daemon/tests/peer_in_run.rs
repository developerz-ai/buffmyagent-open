//! A process inside a run the daemon holds cannot lift a kill's pause on the socket, and the
//! daemon tells a command whether it asks from inside a run (`am-i-in-a-run`), from the peer's
//! session against its runs' sessions (`105/14`, review round 3).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use bma_daemon::Layout;
use bma_daemon::ipc::{
    ControlPlane, IN_A_RUN, Unanswered, ask, bind, in_a_run_blocking, serve, state_mark,
};
use bma_daemon::runs::Runs;
use bma_shim::run_mode::{OsProcesses, own_uid};
use bma_shim::{Processes, RunHandles};
use serde_json::{Value, json};

fn layout(dir: &tempfile::TempDir) -> Layout {
    Layout::new(dir.path().join("c"), dir.path().join("s"))
}

/// The state directory it serves.
struct Answers(String);

impl ControlPlane for Answers {
    fn state(&self) -> Option<&str> {
        Some(&self.0)
    }

    fn answer(&self, cmd: &str) -> Value {
        json!({ "ok": true, "cmd": cmd, "state": self.0 })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_is_refused_from_inside_a_run_and_the_daemon_says_who_is_inside() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run/daemon.sock");
    assert_eq!(
        in_a_run_blocking(&layout(&dir), &path),
        Err(Unanswered::NotRunning),
        "no daemon, no run"
    );
    let listener = bind(&path).await.unwrap();
    let runs = Arc::new(Runs::new(RunHandles::new(
        own_uid(),
        None,
        Arc::new(OsProcesses),
    )));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(serve(
        listener,
        Arc::new(Answers(state_mark(&layout(&dir).state_dir))),
        Arc::clone(&runs),
        stopped,
    ));

    // Outside every run: the control plane answers resume.
    assert_eq!(ask(&path, IN_A_RUN).await.unwrap()["in_run"], false);
    assert_eq!(ask(&path, "resume").await.unwrap()["cmd"], "resume");
    // A daemon holds the lock of its state directory while it runs.
    let _held = layout(&dir).lock().unwrap();
    let (blocking, own) = (path.clone(), layout(&dir));
    let outside = tokio::task::spawn_blocking(move || in_a_run_blocking(&own, &blocking));
    assert_eq!(outside.await.unwrap(), Ok(false));

    // This test process becomes a run's session, as a run's shell would be.
    let me = OsProcesses
        .tree_of(i32::try_from(std::process::id()).unwrap())
        .unwrap();
    let _handle = runs.handles().issue("acme/run-1").unwrap();
    runs.handles().attach("acme/run-1", me).unwrap();
    assert_eq!(ask(&path, IN_A_RUN).await.unwrap()["in_run"], true);
    for line in ["resume", "resume acme"] {
        let answer = ask(&path, line).await.unwrap();
        assert_eq!(
            answer,
            json!({ "ok": false, "code": "X_HELPER_APPROVAL_REFUSED" }),
            "{line}"
        );
    }
    // What does not widen still answers.
    assert_eq!(ask(&path, "status").await.unwrap()["cmd"], "status");
    // Inside is inside, also for a command that acts on another state directory.
    let other = Layout::new(dir.path().join("c"), dir.path().join("other"));
    let blocking = path.clone();
    let inside = tokio::task::spawn_blocking(move || in_a_run_blocking(&other, &blocking));
    assert_eq!(inside.await.unwrap(), Ok(true));

    runs.handles().end("acme/run-1");
    assert_eq!(ask(&path, "resume").await.unwrap()["cmd"], "resume");
    stop.send_replace(true);
    server.await.unwrap();
}
