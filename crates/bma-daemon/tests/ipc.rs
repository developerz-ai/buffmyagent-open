//! The local socket: owner only, 0600 in a 0700 directory, first line decides, another user is
//! refused (through the `Peer` seam: a test cannot connect as another uid).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use bma_daemon::ipc::{
    ControlPlane, MAX_SOCKET_PATH, Opening, admit_peer, ask, bind, opening, path_refusal, serve,
};
use bma_daemon::runs::Runs;
use bma_shim::run_mode::{OsProcesses, own_uid};
use bma_shim::{Peer, RunHandles};
use bma_types::Code;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Answers;

impl ControlPlane for Answers {
    fn answer(&self, cmd: &str) -> Value {
        json!({ "ok": true, "cmd": cmd })
    }
}

#[test]
fn a_peer_of_another_user_is_refused() {
    let me = own_uid();
    assert!(
        admit_peer(
            Peer {
                pid: Some(1),
                uid: me
            },
            me
        )
        .is_ok()
    );
    assert_eq!(
        admit_peer(
            Peer {
                pid: Some(1),
                uid: me + 1
            },
            me
        ),
        Err(Code::HelperRunHandleRefused)
    );
    assert_eq!(
        admit_peer(Peer { pid: None, uid: 0 }, me.max(1)),
        Err(Code::HelperRunHandleRefused)
    );
}

#[test]
fn the_first_bytes_decide() {
    assert_eq!(opening(br#"{"run_handle":"x"}"#), Opening::Run);
    assert_eq!(opening(br#"{"cmd":"status"}"#), Opening::Control);
    assert_eq!(opening(br#"{"#), Opening::Short);
    assert_eq!(opening(br#"{"c"#), Opening::Short);
    assert_eq!(opening(b"GET / HTTP/1.1"), Opening::Unknown);
    assert_eq!(opening(br#"{"cmdx"#), Opening::Unknown);
}

#[tokio::test]
async fn the_socket_is_private_and_answers_one_control_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run/daemon.sock");
    let listener = bind(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let parent = std::fs::metadata(path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(parent & 0o777, 0o700);
    let runs = Arc::new(Runs::new(RunHandles::new(
        own_uid(),
        None,
        Arc::new(OsProcesses),
    )));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(serve(listener, Arc::new(Answers), runs, stopped));
    assert_eq!(
        ask(&path, "status").await.unwrap(),
        json!({ "ok": true, "cmd": "status" })
    );

    // A second daemon on the same socket is refused while the first answers.
    assert_eq!(bind(&path).await.err(), Some(Code::HelperBusy));

    // Anything else is closed without an answer.
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    // Closed with the request unread: an empty read or a reset, never an answer.
    let read = stream.read_to_end(&mut answer).await;
    assert!(read.is_err() || answer.is_empty());

    // A run handle nobody issued is refused.
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    stream
        .write_all(b"{\"run_handle\":\"bm90LWEtaGFuZGxl\"}\n")
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    assert!(answer.contains("X_HELPER_RUN_HANDLE_REFUSED"), "{answer}");

    stop.send_replace(true);
    server.await.unwrap();
}

#[tokio::test]
async fn a_socket_directory_open_to_others_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let path = open.join("daemon.sock");
    assert!(bind(&path).await.is_err());
    // Said with the folder, its rights and the way out; not once it is private, or not made yet.
    let said = path_refusal(&path).unwrap();
    for part in [open.to_str().unwrap(), "rights 777", "chmod 700"] {
        assert!(said.contains(part), "{said}");
    }
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(path_refusal(&path), None);
    assert_eq!(path_refusal(&open.join("run/daemon.sock")), None);
}

/// The limit is the system's own: the longest path it takes is allowed here, and one byte more is
/// refused by both, with both numbers in the sentence.
#[test]
fn a_path_no_socket_can_have_is_named_with_its_length_and_the_limit() {
    // In a folder that is not made yet, so its length alone is judged.
    let path = |bytes: usize| std::path::PathBuf::from(format!("/none/{}", "a".repeat(bytes - 6)));
    let system = |path: &std::path::Path| std::os::unix::net::SocketAddr::from_pathname(path);
    let longest = path(MAX_SOCKET_PATH);
    assert!(system(&longest).is_ok());
    assert_eq!(path_refusal(&longest), None);
    let over = path(MAX_SOCKET_PATH + 1);
    assert!(system(&over).is_err());
    let said = path_refusal(&over).unwrap();
    for part in [
        format!("{} bytes long", MAX_SOCKET_PATH + 1),
        format!("allows {MAX_SOCKET_PATH}"),
        "BMA_DAEMON_SOCKET".to_owned(),
    ] {
        assert!(said.contains(&part), "{said}");
    }
}
