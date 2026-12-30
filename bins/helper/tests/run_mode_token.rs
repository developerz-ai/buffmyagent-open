//! 105/08's risky part: a run's agent token reaching the model through the client's process.
//! The real `buffmyagent mcp --run <handle>` joins a run's process group, talks to a daemon this
//! test plays, and answers protocol lines on stdout; meanwhile its environment, command line and
//! every readable page of its memory are searched for the token the daemon forwards with.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Seek, SeekFrom};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use bma_shim::run_gate::RunTree;
use bma_shim::run_mode::{OsProcesses, own_session, own_uid, serve_run};
use bma_shim::{App, Fixed, Forwarder, RunHandles, Token};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;

const TOKEN: &str = "run-token-canary-held-only-by-the-daemon";

/// True when any readable mapping of `pid` holds `needle`.
fn memory_holds(pid: u32, needle: &[u8]) -> bool {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut scanned = 0usize;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (range, perms) = (fields.next().unwrap(), fields.next().unwrap());
        if !perms.starts_with('r') || line.ends_with("[vvar]") || line.ends_with("[vsyscall]") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let start = u64::from_str_radix(start, 16).unwrap();
        let end = u64::from_str_radix(end, 16).unwrap();
        let mut region = vec![0u8; (end - start) as usize];
        if mem.seek(SeekFrom::Start(start)).is_err() || mem.read_exact(&mut region).is_err() {
            continue;
        }
        scanned += region.len();
        if region.windows(needle.len()).any(|window| window == needle) {
            return true;
        }
    }
    assert!(
        scanned > 1 << 20,
        "read the shim's memory ({scanned} bytes)"
    );
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shim_in_a_run_never_holds_the_runs_token() {
    // The daemon issues the run's handle, bma-proc starts the run in a session of its own (here
    // the shim is the whole run), then the daemon attaches the run's tree and starts accepting.
    let handles = Arc::new(RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ));
    let handle = handles.issue("run-a").unwrap();
    let (attached, accept) = tokio::sync::oneshot::channel::<()>();

    // In a folder of this user alone, as a daemon makes it: a handle is sent nowhere else.
    let folder = tempfile::tempdir().unwrap();
    let socket = folder.path().join("d.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let daemon = handles.clone();
    tokio::spawn(async move {
        accept.await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        // An app the broker refuses to dial (loopback): the answers are errors, and the token
        // is in this process only.
        let app = App::new("https://127.0.0.1:9").unwrap();
        let token = Token::new(TOKEN.to_owned());
        let forwarder = Arc::new(Forwarder::new(app, Arc::new(Fixed::new(Some(token)))));
        let _ = serve_run(stream, &daemon, |_| Some(forwarder)).await;
    });

    let mut shim = Command::new("setsid")
        .arg(env!("CARGO_BIN_EXE_buffmyagent"))
        .args(["mcp", "--run", handle.reveal()])
        .env("BMA_DAEMON_SOCKET", &socket)
        .env("BMA_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = shim.id().unwrap() as i32;
    handles
        .attach(
            "run-a",
            RunTree {
                session: pid,
                group: pid,
            },
        )
        .unwrap();
    attached.send(()).unwrap();
    let mut stdin = shim.stdin.take().unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    let mut stdout = BufReader::new(shim.stdout.take().unwrap()).lines();
    let mut lines = Vec::new();
    for _ in 0..2 {
        let line = tokio::time::timeout(Duration::from_secs(20), stdout.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        lines.push(line);
    }

    // Mid-session: the shim has relayed two requests the daemon sent with the token.
    let pid = shim.id().unwrap();
    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    for (what, bytes) in [("environment", &environ), ("command line", &cmdline)] {
        assert!(
            !bytes.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()),
            "token in the {what}"
        );
    }
    // The scan finds what is there: a string the shim itself carries.
    assert!(memory_holds(pid, b"joining the run through the daemon"));
    assert!(
        !memory_holds(pid, TOKEN.as_bytes()),
        "token in the shim's memory"
    );

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(20), shim.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    for line in &lines {
        let message: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            message["jsonrpc"], "2.0",
            "stdout carries protocol lines only: {line}"
        );
    }
    assert!(stdout.next_line().await.unwrap().is_none());
    let mut stderr = String::new();
    shim.stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .await
        .unwrap();
    assert!(
        stderr.contains("joining the run"),
        "TRACE logs went to stderr: {stderr}"
    );
}
