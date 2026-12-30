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
    fn start(home: &Path, vars: &[(&str, &Path)]) -> Self {
        let mut run = helper(home, vars, &["run"]);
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

    let daemon = Daemon::start(&home, &[]);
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

/// Two state directories of one user share `$XDG_RUNTIME_DIR`, and with it the usual socket.
#[test]
fn a_command_never_stops_the_daemon_of_another_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let [runtime, ana, ben] = ["run", "ana", "ben"].map(|name| {
        let at = dir.path().join(name);
        std::fs::create_dir(&at).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
        at
    });
    let vars = [("XDG_RUNTIME_DIR", runtime.as_path())];
    let daemon = Daemon::start(&ana, &vars);
    let until = Instant::now() + Duration::from_secs(20);
    while !ask(&ana, &vars, &["status"]).1.contains("no enrolment") {
        assert!(Instant::now() < until, "no answer");
        std::thread::sleep(Duration::from_millis(50));
    }
    for command in ["status", "stop-all"] {
        let (_, told) = ask(&ben, &vars, &[command]);
        assert!(told.contains(DOWN), "{command}: {told}");
        let (_, told) = ask(&ana, &vars, &[command]);
        assert!(!told.contains(DOWN), "{command}: {told}");
    }
    daemon.stop();
}

/// Ana's daemon has a socket of its own, and an earlier version's daemon of another state directory
/// listens at the shared place, where a command without the variable looks. It says nothing of whose
/// it is, and is asked to stop nothing: ana's runs would go on.
#[test]
fn an_earlier_daemon_of_another_state_directory_is_not_stopped_in_place_of_ours() {
    let dir = tempfile::tempdir().unwrap();
    let [runtime, shared, ana, ben] = ["run", "run/buffmyagent", "ana", "ben"].map(|name| {
        let at = dir.path().join(name);
        std::fs::create_dir(&at).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
        at
    });
    let own = dir.path().join("a.sock");
    let named = [("BMA_DAEMON_SOCKET", own.as_path())];
    let daemon = Daemon::start(&ana, &named);
    let until = Instant::now() + Duration::from_secs(20);
    while !ask(&ana, &named, &["status"]).1.contains("no enrolment") {
        assert!(Instant::now() < until, "no answer");
        std::thread::sleep(Duration::from_millis(50));
    }
    // It answers `status`, and one line more if one is sent.
    let earlier = earlier_daemon(&ben, shared.join("daemon.sock"), 2);
    let vars = [("XDG_RUNTIME_DIR", runtime.as_path())];
    let (code, told) = ask(&ana, &vars, &["stop-all"]);
    assert_eq!(code, Some(1), "{told}");
    assert!(told.contains("BMA_DAEMON_SOCKET"), "{told}");
    let next = || earlier.heard.recv_timeout(Duration::from_secs(10));
    assert_eq!(next().as_deref(), Ok("{\"cmd\":\"status\"}\n"));
    // Connected to once more, to see who listens, and told nothing.
    assert_eq!(next().as_deref(), Ok(""));
    daemon.stop();
}

/// What stands in for a daemon of an earlier version.
struct Earlier {
    /// Held while it runs.
    _lock: std::fs::File,
    answers: std::thread::JoinHandle<()>,
    /// Every line it got.
    heard: std::sync::mpsc::Receiver<String>,
}

/// A daemon as every version before this one ran: the lock of its state directory, and its socket
/// at `socket`. It answers `asked` control lines.
fn earlier_daemon(state: &Path, socket: PathBuf, asked: usize) -> Earlier {
    let lock = Layout::new(state.with_file_name("c"), state)
        .lock()
        .unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (tell, heard) = std::sync::mpsc::channel();
    let answers = std::thread::spawn(move || {
        for _ in 0..asked {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let _ = tell.send(line);
            // Nobody is there any more when nothing was asked.
            let _ = stream.write_all(b"{\"ok\":true,\"enrolments\":[]}\n");
        }
    });
    Earlier {
        _lock: lock,
        answers,
        heard,
    }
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
        // `status`, and `stop-all`, which asks for the status first.
        3,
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
    daemon.answers.join().unwrap();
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
    daemon.answers.join().unwrap();
}
