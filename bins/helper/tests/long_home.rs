//! The daemon and the commands that talk to it, with a home folder too long for a socket inside it
//! and no variable set; and beside a daemon of an earlier version, which listens at the place that
//! was always the default.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use bma_daemon::Layout;

/// `buffmyagent` with nothing but a home and `vars`.
fn helper(home: &Path, vars: &[(&str, &Path)], args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_buffmyagent"));
    command.args(args).env_clear().env("HOME", home);
    for (name, value) in vars {
        command.env(name, value);
    }
    command
}

/// The exit status and everything said.
fn said(output: &Output) -> (Option<i32>, String) {
    let text = [&output.stdout[..], &output.stderr[..]].concat();
    (output.status.code(), String::from_utf8(text).unwrap())
}

fn ask(home: &Path, vars: &[(&str, &Path)], args: &[&str]) -> (Option<i32>, String) {
    said(&helper(home, vars, args).output().unwrap())
}

/// Ended with the test, whatever it found.
struct Daemon(Child);

impl Daemon {
    fn start(home: &Path) -> Self {
        let mut run = helper(home, &[], &["run"]);
        Self(
            run.stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    /// SIGTERM, and its end.
    fn stop(mut self) {
        let pid = rustix::process::Pid::from_child(&self.0);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const DOWN: &str = "is not running";

#[test]
fn run_status_and_stop_all_work_in_a_long_home_with_no_variable_set() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("h".repeat(120));
    std::fs::create_dir(&home).unwrap();
    let (_, down) = ask(&home, &[], &["status"]);
    assert!(down.contains(DOWN), "{down}");

    let daemon = Daemon::start(&home);
    let until = Instant::now() + Duration::from_secs(20);
    let answered = loop {
        let (code, status) = ask(&home, &[], &["status"]);
        assert_eq!(code, Some(0), "{status}");
        // Starting: it says that a daemon is there, or that none is yet.
        if status.contains("no enrolment") {
            break status;
        }
        assert!(Instant::now() < until, "no answer: {status}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!answered.contains(DOWN), "{answered}");
    let (code, stopped) = ask(&home, &[], &["stop-all"]);
    assert_eq!(
        (code, stopped.contains(DOWN)),
        (Some(0), false),
        "{stopped}"
    );
    // The same place for the next `run`, which therefore starts no second one.
    let (code, second) = ask(&home, &[], &["run"]);
    assert_eq!(code, Some(1), "{second}");
    assert!(second.contains("X_HELPER_BUSY"), "{second}");

    daemon.stop();
    let (_, down) = ask(&home, &[], &["status"]);
    assert!(down.contains(DOWN), "{down}");
}

/// A daemon as every version before this one ran: the lock of its state directory, and its socket
/// at `socket`. It answers `asked` control lines.
fn earlier_daemon(state: &Path, socket: PathBuf, asked: usize) -> std::thread::JoinHandle<()> {
    let lock = Layout::new(state.with_file_name("c"), state)
        .lock()
        .unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::thread::spawn(move || {
        for _ in 0..asked {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream
                .write_all(b"{\"ok\":true,\"enrolments\":[]}\n")
                .unwrap();
        }
        drop(lock);
    })
}

#[test]
fn a_daemon_of_an_earlier_version_is_found_where_it_always_listened() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("s");
    let vars = [("BMA_STATE_DIR", state.as_path())];
    let daemon = earlier_daemon(
        &state,
        {
            std::fs::create_dir(&state).unwrap();
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
            state.join("daemon.sock")
        },
        2,
    );
    let (_, run) = ask(dir.path(), &vars, &["run"]);
    assert!(run.contains("X_HELPER_BUSY"), "{run}");
    let (_, status) = ask(dir.path(), &vars, &["status"]);
    assert!(
        status.contains("no enrolment") && !status.contains(DOWN),
        "{status}"
    );
    let (code, stopped) = ask(dir.path(), &vars, &["stop-all"]);
    assert_eq!(
        (code, stopped.contains(DOWN)),
        (Some(0), false),
        "{stopped}"
    );
    daemon.join().unwrap();
}

/// The daemon was given a short socket, as an earlier version needs in a long home; the commands
/// were not, and look at the default.
#[test]
fn a_daemon_that_was_given_a_socket_is_not_called_stopped_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("s".repeat(120));
    let vars = [("BMA_STATE_DIR", state.as_path())];
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("d.sock");
    let daemon = earlier_daemon(&state, socket.clone(), 1);
    let (_, run) = ask(dir.path(), &vars, &["run"]);
    assert!(run.contains("X_HELPER_BUSY"), "{run}");
    for command in ["status", "stop-all", "doctor"] {
        let (_, told) = ask(dir.path(), &vars, &[command]);
        assert!(told.contains("BMA_DAEMON_SOCKET"), "{command}: {told}");
        assert!(!told.contains(DOWN), "{command}: {told}");
    }
    let named = [vars[0], ("BMA_DAEMON_SOCKET", socket.as_path())];
    let (_, status) = ask(dir.path(), &named, &["status"]);
    assert!(status.contains("no enrolment"), "{status}");
    daemon.join().unwrap();
}
