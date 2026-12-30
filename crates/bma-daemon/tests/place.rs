//! Where the daemon's socket lies when nobody names a place, and who is asked there: the place
//! every helper before used while it fits, a short one of the user's own where it does not, and
//! never a folder somebody else put there first.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bma_daemon::Layout;
use bma_daemon::ipc::{
    IN_A_RUN, MAX_SOCKET_PATH, Unanswered, ask_control, ask_own, bind, default_socket,
    in_a_run_blocking, path_refusal, state_mark,
};
use bma_shim::run_mode::own_uid;
use bma_types::Code;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// A state directory whose own `daemon.sock` has a path of `bytes`.
fn state(bytes: usize) -> PathBuf {
    let name = bytes - "/h//daemon.sock".len();
    PathBuf::from("/h").join("n".repeat(name))
}

#[test]
fn the_place_every_helper_used_stays_while_it_fits() {
    let runtime = Path::new("/run/user/1000");
    assert_eq!(
        default_socket(
            Some(runtime),
            Path::new("/home/ana/.local/state/buffmyagent")
        ),
        Path::new("/run/user/1000/buffmyagent/daemon.sock")
    );
    for state in [
        PathBuf::from("/home/ana/.local/state/buffmyagent"),
        PathBuf::from("/Users/ana/Library/Application Support/BuffMyAgent/state"),
        state(MAX_SOCKET_PATH),
    ] {
        assert_eq!(default_socket(None, &state), state.join("daemon.sock"));
    }
}

#[test]
fn a_place_that_is_too_long_gives_way_to_a_short_one_of_this_user() {
    let long = state(MAX_SOCKET_PATH + 1);
    let short = default_socket(None, &long);
    let folder = PathBuf::from(format!("/tmp/buffmyagent-{}", own_uid()));
    assert_eq!(short.parent(), Some(folder.as_path()));
    assert!(short.as_os_str().len() < 60, "{}", short.display());
    // Every command finds the same one, and a daemon of another state directory is another one.
    assert_eq!(default_socket(None, &long), short);
    assert_ne!(default_socket(None, &long.join("b")), short);
    // A folder for sockets that is itself too long is no better.
    assert_eq!(default_socket(Some(&long), &long), short);
}

/// A home behind a link, as `/home` is on some systems: one directory, one socket, by every path to
/// it, and the same before the daemon made it.
#[test]
fn one_state_directory_has_one_place_by_every_path_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("r".repeat(120));
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("l".repeat(130));
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let place = |home: &Path| default_socket(None, &home.join("state/buffmyagent"));
    let before = place(&real);
    assert!(before.starts_with(format!("/tmp/buffmyagent-{}", own_uid())));
    assert_eq!(place(&link), before);
    std::fs::create_dir_all(real.join("state/buffmyagent")).unwrap();
    assert_eq!((place(&real), place(&link)), (before.clone(), before));
}

/// What answers `status` at `socket` as a daemon does, and counts every other line it gets.
fn answering(
    listener: tokio::net::UnixListener,
    state: Option<String>,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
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
    assert_eq!(*heard.lock().unwrap(), ["stop-all", IN_A_RUN]);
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

/// A daemon of an earlier version does not say which it serves: ours while our lock is held.
#[tokio::test]
async fn an_earlier_daemon_is_ours_while_our_lock_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path().join("c"), dir.path().join("s"));
    let socket = dir.path().join("run/d.sock");
    let heard = answering(bind(&socket).await.unwrap(), None);
    assert_eq!(
        ask_own(&layout, &socket, "stop-all").await,
        Err(Unanswered::NotRunning)
    );
    assert!(heard.lock().unwrap().is_empty());
    let _held = layout.lock().unwrap();
    assert!(ask_own(&layout, &socket, "stop-all").await.is_ok());
    assert_eq!(*heard.lock().unwrap(), ["stop-all"]);
}

/// A folder of another user: the system's own, or one given away where the tests run as root.
fn of_another_user(dir: &Path) -> PathBuf {
    if own_uid() != 0 {
        return PathBuf::from("/usr");
    }
    let theirs = dir.join("theirs");
    std::fs::create_dir(&theirs).unwrap();
    std::os::unix::fs::chown(&theirs, Some(65_534), Some(65_534)).unwrap();
    theirs
}

/// In a shared temporary folder somebody else may make the folder first. Nothing is bound there and
/// nothing is sent there, also where somebody listens and would answer.
#[tokio::test]
async fn a_folder_somebody_else_put_there_is_refused_and_never_asked() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    let real_socket = real.join("d.sock");
    let listener = bind(&real_socket).await.unwrap();
    let asked = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        let mut read = tokio::io::BufReader::new(&mut stream);
        read.read_line(&mut line).await.unwrap();
        stream.write_all(b"{\"ok\":true}\n").await.unwrap();
        line
    });
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let theirs = of_another_user(dir.path());
    for (folder, says) in [
        (&link, "a link"),
        (&file, "a link"),
        (&theirs, "another user"),
    ] {
        let socket = folder.join("d.sock");
        assert_eq!(
            ask_control(&socket, "status").await,
            Err(Unanswered::NotOurs),
            "{}",
            folder.display()
        );
        assert_eq!(
            bind(&socket).await.err(),
            Some(Code::HelperEnrolmentInvalid)
        );
        let said = path_refusal(&socket).unwrap();
        for part in [folder.to_str().unwrap(), says, "BMA_DAEMON_SOCKET"] {
            assert!(said.contains(part), "{said}");
        }
    }
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        ask_control(&real_socket, "status").await,
        Err(Unanswered::NotOurs),
        "a folder others can change"
    );
    assert!(!asked.is_finished(), "somebody was asked");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ask_control(&real_socket, "status").await.is_ok());
    assert!(asked.await.unwrap().contains("status"));
}

/// Nobody listens at the socket, and a daemon holds the state directory: it listens elsewhere,
/// whatever its version. Only a free lock means that none runs.
#[tokio::test]
async fn a_daemon_that_listens_elsewhere_is_not_called_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path().join("c"), dir.path().join("s"));
    let nobody = Unanswered::NotRunning;
    assert_eq!(nobody.or_elsewhere(&layout), nobody, "never started");
    assert!(!dir.path().join("s").exists(), "asking made a folder");
    let held = layout.lock().unwrap();
    assert_eq!(nobody.or_elsewhere(&layout), Unanswered::Elsewhere);
    for why in [Unanswered::Unconfirmed, Unanswered::NotOurs] {
        assert_eq!(why.or_elsewhere(&layout), why);
    }
    drop(held);
    assert_eq!(nobody.or_elsewhere(&layout), nobody, "stopped");
    // Whether it is held cannot be told: not "stopped".
    let lock = dir.path().join("s/daemon.lock");
    std::fs::remove_file(&lock).unwrap();
    std::os::unix::fs::symlink(&lock, &lock).unwrap();
    assert_eq!(nobody.or_elsewhere(&layout), Unanswered::Unconfirmed);
    // A pipe in its place would hold up whoever opens it.
    std::fs::remove_file(&lock).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&lock).status();
    assert!(made.unwrap().success());
    assert_eq!(nobody.or_elsewhere(&layout), Unanswered::Unconfirmed);
}

/// A command that asks holds the lock for an instant: a daemon that starts then is not refused.
#[test]
fn a_daemon_starts_beside_a_command_that_only_asks() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path().join("c"), dir.path().join("s"));
    drop(layout.lock().unwrap());
    let asks = std::fs::File::open(dir.path().join("s/daemon.lock")).unwrap();
    asks.try_lock_shared().unwrap();
    let ends = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(asks);
    });
    assert!(layout.lock().is_ok());
    ends.join().unwrap();
}
