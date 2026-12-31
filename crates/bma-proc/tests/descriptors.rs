//! What the helper has open is not the run's. The helper opens everything so that it closes when a
//! program starts; what it was itself started with, or a library opened, may not be.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::fs::File;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use bma_proc::Sandbox;
use bma_sandbox::{Mode, Reach};
use rustix::io::{FdFlags, fcntl_setfd};
use support::{Cleanup, running, scratch, sh, spawner, trampoline, until};

const TEXT: &str = "of-the-helper";

/// Reads from the descriptor of its first argument into `got`, and writes to that of its second. It
/// leaves `looked` once it tried both.
const SCRIPT: &str = r#"exec perl -e 'open(F, "<&=", $ARGV[0]) and open(G, ">", "got") and print G <F>;
    open(S, ">&=", $ARGV[1]) and syswrite(S, "sent");
    open(L, ">", "looked") or exit 1;'"#;

/// A file and a connection of this process, which every program it starts gets, and the other end.
fn opened(at: &Path) -> (File, TcpStream, TcpStream) {
    let path = at.join("file");
    std::fs::write(&path, TEXT).unwrap();
    let file = File::open(path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (theirs, _) = listener.accept().unwrap();
    for fd in [file.as_fd(), ours.as_fd()] {
        fcntl_setfd(fd, FdFlags::empty()).unwrap();
    }
    (file, ours, theirs)
}

/// What came out of the file and through the connection, once the run in `folder` ended.
fn came(folder: &Path, ours: TcpStream, mut theirs: TcpStream) -> (String, String) {
    drop(ours);
    let mut sent = String::new();
    theirs.read_to_string(&mut sent).unwrap();
    let got = std::fs::read_to_string(folder.join("got")).unwrap_or_default();
    (got, sent)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_gets_its_streams_and_nothing_else_the_helper_has_open() {
    let dir = scratch();
    let at = dir.path().canonicalize().unwrap();
    std::fs::create_dir(at.join("home")).unwrap();
    // Started by anything else, the same program has both.
    let (file, ours, theirs) = opened(&at);
    let script = format!("{SCRIPT} {} {}", file.as_raw_fd(), ours.as_raw_fd());
    let mut plain = Command::new("sh");
    let ran = plain.args(["-c", &script]).current_dir(&at).status();
    assert!(ran.unwrap().success());
    assert_eq!(came(&at, ours, theirs), (TEXT.into(), "sent".into()));

    let rules = |mode, own: &str| {
        Sandbox::Keys(Box::new(Reach {
            mode,
            home: at.join("home"),
            own: vec![at.join(own)],
            ..Reach::default()
        }))
    };
    for (name, sandbox) in [
        ("off", Sandbox::Off),
        ("none", rules(Mode::None, "none")),
        ("fs_nonet", rules(Mode::FsNonet, "fs_nonet")),
    ] {
        let (file, ours, theirs) = opened(&at);
        let script = format!("{SCRIPT} {} {}", file.as_raw_fd(), ours.as_raw_fd());
        let mut spec = sh(&at, name, &script);
        spec.sandbox = sandbox;
        let child = spawner().spawn(name, spec).unwrap();
        let mut cleanup = Cleanup::default();
        cleanup.session(child.pid());
        assert_eq!(child.wait().await.code, Some(0), "{name}");
        assert!(at.join(name).join("looked").exists(), "{name}");
        let came = came(&at.join(name), ours, theirs);
        assert_eq!(came, (String::new(), String::new()), "{name}");
    }
}

/// One that came along to the trampoline ends there.
#[test]
fn the_program_gets_nothing_its_trampoline_was_started_with() {
    let dir = scratch();
    let at = dir.path().canonicalize().unwrap();
    let (file, ours, theirs) = opened(&at);
    let script = format!("{SCRIPT} {} {}", file.as_raw_fd(), ours.as_raw_fd());
    let ran = Command::new(trampoline())
        .args([bma_proc::trampoline::COMMAND, "--helper"])
        .arg(std::process::id().to_string())
        .arg("--cwd")
        .arg(&at)
        .args(["--sandbox", "off", "--", "/bin/sh", "-c", &script])
        .status();
    assert!(ran.unwrap().success() && at.join("looked").exists());
    assert_eq!(came(&at, ours, theirs), (String::new(), String::new()));
}

/// Whoever started the helper with a pipe reads until its last writer is gone. No part of a run is one:
/// not its program, and not what watches over it.
#[tokio::test(flavor = "multi_thread")]
async fn a_pipe_the_helper_was_started_with_ends_while_a_run_goes_on() {
    let dir = scratch();
    let at = dir.path().canonicalize().unwrap();
    let (mut reader, writer) = std::io::pipe().unwrap();
    fcntl_setfd(&writer, FdFlags::empty()).unwrap();
    let spec = sh(&at, "w", "echo > runs; exec sleep 600");
    let child = spawner().spawn("w", spec).unwrap();
    let mut cleanup = Cleanup::default();
    cleanup.session(child.pid());
    let runs = || at.join("w/runs").exists();
    assert!(until(Duration::from_secs(10), runs).await);
    drop(writer);
    let ended = tokio::task::spawn_blocking(move || {
        let mut said = String::new();
        reader.read_to_string(&mut said).map(|_| said)
    });
    let ended = tokio::time::timeout(Duration::from_secs(5), ended).await;
    let still = running(child.pid());
    drop(cleanup);
    assert_eq!(
        ended.expect("the pipe has a writer left").unwrap().unwrap(),
        ""
    );
    assert!(still);
}
