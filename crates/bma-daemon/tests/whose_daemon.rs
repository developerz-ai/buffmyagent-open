//! Whose daemon a command speaks to: the usual socket is one for each user, so another state
//! directory's daemon, or one of an earlier version, may listen there. Only our own is told to stop
//! or resume anything.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bma_daemon::Layout;
use bma_daemon::ipc::{
    ControlPlane, IN_A_RUN, Unanswered, ask_control, ask_own, bind, in_a_run_blocking, serve,
    state_mark,
};
use bma_daemon::runs::Runs;
use bma_shim::RunHandles;
use bma_shim::run_mode::{OsProcesses, own_uid};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// What answers `status` at `socket` as a daemon does, and counts every other line it gets.
fn answering(listener: tokio::net::UnixListener, state: Option<String>) -> Arc<Mutex<Vec<String>>> {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let told = heard.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut line = String::new();
            let mut read = tokio::io::BufReader::new(&mut stream);
            read.read_line(&mut line).await.unwrap();
            let line: serde_json::Value = serde_json::from_str(&line).unwrap();
            let cmd = line["cmd"].as_str().unwrap().to_owned();
            let mut answer = serde_json::json!({ "ok": true, "in_run": false });
            if cmd == "status" {
                answer["state"] = state.clone().into();
            } else {
                told.lock().unwrap().push(cmd);
            }
            let _ = stream.write_all(format!("{answer}\n").as_bytes()).await;
        }
    });
    heard
}

/// `$XDG_RUNTIME_DIR` is one for each user: the daemon that listens there may be another state
/// directory's, and is told to stop nothing.
#[tokio::test]
async fn the_daemon_of_another_state_directory_is_asked_who_it_is_and_no_more() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| Layout::new(dir.path().join("c"), dir.path().join(name));
    let (ours, theirs) = (at("ours"), at("theirs"));
    let socket = dir.path().join("run/d.sock");
    let heard = answering(
        bind(&socket).await.unwrap(),
        Some(state_mark(&dir.path().join("theirs"))),
    );
    let said = |layout: Layout| {
        let socket = socket.clone();
        tokio::task::spawn_blocking(move || in_a_run_blocking(&layout, &socket))
    };
    let _held = theirs.lock().unwrap();
    assert!(ask_own(&theirs, &socket, "stop-all").await.is_ok());
    assert_eq!(said(at("theirs")).await.unwrap(), Ok(false));
    assert_eq!(*heard.lock().unwrap(), ["stop-all", IN_A_RUN, IN_A_RUN]);
    heard.lock().unwrap().clear();
    let down = Err(Unanswered::NotRunning);
    assert_eq!(ask_own(&ours, &socket, "stop-all").await, down);
    assert_eq!(ask_own(&ours, &socket, "status").await, down);
    assert_eq!(said(at("ours")).await.unwrap(), Err(Unanswered::NotRunning));
    // Ours runs too, and listens at a socket of its own.
    let _own = ours.lock().unwrap();
    let elsewhere = Err(Unanswered::Elsewhere);
    assert_eq!(ask_own(&ours, &socket, "stop-all").await, elsewhere);
    // Whether this is a run of ours is not that daemon's to say.
    assert_eq!(said(at("ours")).await.unwrap(), Err(Unanswered::Elsewhere));
    assert_eq!(*heard.lock().unwrap(), [IN_A_RUN, IN_A_RUN]);
}

/// A daemon of an earlier version does not say which it serves. It is stopped only when it is known
/// to be ours: its socket lies in our state directory, or the system says that it holds our lock.
#[tokio::test]
async fn an_earlier_daemon_is_ours_when_it_holds_our_lock() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path().join("c"), dir.path().join("s"));
    let shared = dir.path().join("run/d.sock");
    let heard = answering(bind(&shared).await.unwrap(), None);
    let stop = |socket: PathBuf| {
        let layout = &layout;
        async move { ask_own(layout, &socket, "stop-all").await.map(|_| ()) }
    };
    assert_eq!(stop(shared.clone()).await, Err(Unanswered::NotRunning));
    assert!(heard.lock().unwrap().is_empty());
    let held = layout.lock().unwrap();
    // This process listens and holds the lock.
    let known = cfg!(target_os = "linux");
    let told = if known {
        Ok(())
    } else {
        Err(Unanswered::Elsewhere)
    };
    assert_eq!(stop(shared.clone()).await, told);
    assert_eq!(heard.lock().unwrap().len(), usize::from(known));
    heard.lock().unwrap().clear();
    let inside = layout.state_dir.join("daemon.sock");
    let own = answering(bind(&inside).await.unwrap(), None);
    assert_eq!(stop(inside).await, Ok(()));
    // Also by a command that looks at another place, where nobody listens.
    assert_eq!(stop(dir.path().join("run/nobody.sock")).await, Ok(()));
    assert_eq!(*own.lock().unwrap(), ["stop-all", "stop-all"]);
    drop(held);
}

/// The daemon that said it is ours ended, and another state directory's took the socket before the
/// command came: it refuses the line, and none of its runs stops.
#[tokio::test]
async fn a_daemon_refuses_a_line_for_another_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let ours = Layout::new(dir.path().join("c"), dir.path().join("ours"));
    let socket = dir.path().join("run/d.sock");
    let listener = bind(&socket).await.unwrap();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let theirs = Theirs {
        first: Mutex::new(Some(state_mark(&ours.state_dir))),
        own: state_mark(&dir.path().join("theirs")),
        heard: heard.clone(),
    };
    let runs = Arc::new(Runs::new(RunHandles::new(
        own_uid(),
        None,
        Arc::new(OsProcesses),
    )));
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(serve(listener, Arc::new(theirs), runs, stopped));
    let told = ask_own(&ours, &socket, "stop-all").await;
    assert_eq!(told, Err(Unanswered::NotRunning));
    assert_eq!(*heard.lock().unwrap(), ["status"]);
}

/// Answers the first `status` as the daemon that listened before it.
struct Theirs {
    first: Mutex<Option<String>>,
    own: String,
    heard: Arc<Mutex<Vec<String>>>,
}

impl ControlPlane for Theirs {
    fn state(&self) -> Option<&str> {
        Some(&self.own)
    }

    fn answer(&self, cmd: &str) -> serde_json::Value {
        self.heard.lock().unwrap().push(cmd.to_owned());
        let state = self.first.lock().unwrap().take();
        serde_json::json!({ "ok": true, "state": state.as_ref().unwrap_or(&self.own) })
    }
}

/// A listener that never ends its line is not read for ever.
#[tokio::test]
async fn an_answer_without_an_end_is_no_answer() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("run/d.sock");
    let listener = bind(&socket).await.unwrap();
    let sent = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut sent = 0_usize;
        // An answer by itself, and nothing says that it is all of it.
        stream.write_all(b"{\"ok\":true}").await.unwrap();
        while stream.write_all(&[b' '; 64 * 1024]).await.is_ok() {
            sent += 64 * 1024;
        }
        sent
    });
    let told = ask_control(&socket, "status").await;
    assert_eq!(told, Err(Unanswered::Unconfirmed));
    // What was read, and what the system holds between the two.
    assert!(sent.await.unwrap() < 8 * 1024 * 1024);
}
