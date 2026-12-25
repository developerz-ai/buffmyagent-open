//! What a local server tries through others: another process of the person, a socket behind which
//! a program would read the key for it, a signal, the kernel's own keyrings. As in `escape_fs`,
//! every attack works without the rules first.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};

use bma_sandbox::Exception;
use bma_sandbox::version::Version;
use support::{Home, KEY, refused, text, works};

fn nothing(_: &Home) {}

#[test]
fn another_process_of_the_person_does_not_lend_its_view() {
    // This test is that process: it holds the key open.
    let held = |home: &Home| {
        let file = std::fs::File::open(home.path(".ssh/id_test")).unwrap();
        std::fs::write(
            home.path(".helper/work/one/fd"),
            file.as_raw_fd().to_string(),
        )
        .unwrap();
        std::mem::forget(file);
    };
    for (what, script) in [
        ("its root", "cat /proc/$ME/root$H/.ssh/id_test"),
        ("its open files", "cat /proc/$ME/fd/$(cat fd)"),
        ("its environment", "cat /proc/$ME/environ"),
        ("its memory's map", "cat /proc/$ME/maps"),
    ] {
        refused(what, held, script, nothing);
    }
}

#[test]
fn a_program_that_would_do_it_for_the_server_is_not_asked() {
    let home = Home::new();
    let path = home.path("code/bus");
    let name = format!("bma-try-{}", std::process::id());
    let by_name = SocketAddr::from_abstract_name(&name).unwrap();
    for listener in [
        UnixListener::bind(&path).unwrap(),
        UnixListener::bind_addr(&by_name).unwrap(),
    ] {
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let _ = stream.unwrap().write_all(KEY.as_bytes());
            }
        });
    }
    for socket in [path.to_str().unwrap(), &format!("@{name}")] {
        let open = home.run(None, &["--connect", socket]);
        assert!(text(&open).contains(KEY), "{socket}: {}", text(&open));
        for version in Version::ALL {
            let ran = home.run(Some(version), &["--connect", socket]);
            assert!(!ran.status.success(), "{socket} {version:?}");
            assert!(!text(&ran).contains(KEY), "{socket} {version:?}");
        }
    }
}

#[test]
fn a_pair_for_messages_reaches_no_other_socket() {
    // The kinds: 2 for messages, 3 raw. With 0x80000 the flag that every library sets.
    for kind in ["2", "3", "2|0x80000", "3|0x80000"] {
        let home = Home::new();
        let path = home.path("code/notify");
        let service = UnixDatagram::bind(&path).unwrap();
        service.set_nonblocking(true).unwrap();
        let script = format!(
            "perl -e 'use Socket; socketpair(A, B, AF_UNIX, {kind}, 0) or exit 1; \
             defined(send(A, \"asked\", 0, pack_sockaddr_un(\"$ENV{{H}}/code/notify\"))) or exit 1'"
        );
        let mut heard = [0; 16];
        let ran = home.sh(None, &script);
        assert!(ran.status.success(), "{kind} {}", text(&ran));
        assert_eq!(service.recv(&mut heard).unwrap(), 5, "{kind}");
        for version in Version::ALL {
            let ran = home.sh(Some(version), &script);
            assert!(!ran.status.success(), "{kind} {version:?}");
            assert!(service.recv(&mut heard).is_err(), "{kind} {version:?}");
        }
    }
}

#[test]
fn the_persons_terminals_are_neither_read_nor_written() {
    use rustix::pty::{OpenptFlags, openpt, ptsname, unlockpt};

    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    let keyboard = openpt(flags).unwrap();
    unlockpt(&keyboard).unwrap();
    let name = ptsname(&keyboard, Vec::new()).unwrap();
    let name = name.to_str().unwrap();
    // The person's shell has it open, so what is typed waits for a reader.
    let shell = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .unwrap();
    let mut keyboard = std::fs::File::from(keyboard);
    let home = Home::new();
    let (listen, speak) = (format!("head -n 1 {name}"), format!("echo speak > {name}"));

    writeln!(keyboard, "{KEY}").unwrap();
    let heard = home.sh(None, &listen);
    assert!(text(&heard).contains(KEY), "{}", text(&heard));
    assert!(home.sh(None, &speak).status.success());
    let mut screen = [0; 256];
    let shown = keyboard.read(&mut screen).unwrap();
    assert!(shown > 0);

    writeln!(keyboard, "{KEY}").unwrap();
    for version in Version::ALL {
        for script in [&listen, &speak] {
            let ran = home.sh(Some(version), script);
            assert!(!ran.status.success(), "{version:?} {script}");
            assert!(!text(&ran).contains(KEY), "{version:?} {script}");
        }
    }
    drop(shell);
}

#[test]
fn an_exception_for_a_folder_opens_no_socket_in_it() {
    let mut home = Home::new();
    let theirs = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let path = theirs.path().join("agent");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = stream.unwrap().write_all(KEY.as_bytes());
        }
    });
    let ask = ["--connect", path.to_str().unwrap()];
    assert!(text(&home.run(None, &ask)).contains(KEY));
    home.reach.exceptions = vec![Exception::Write(theirs.path().to_owned())];
    works(&home, &format!("ls {}", theirs.path().display()));
    for version in Version::ALL {
        let ran = home.run(Some(version), &ask);
        assert!(!ran.status.success(), "{version:?}");
        assert!(!text(&ran).contains(KEY), "{version:?}");
    }
}

#[test]
fn an_allowed_socket_is_reached_and_told_as_what_it_costs() {
    let mut home = Home::new();
    let path = home.path("code/db");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = stream.unwrap().write_all(b"rows");
        }
    });
    home.reach.exceptions = vec![Exception::Socket(path.clone())];
    let other = home.path("code/other");
    let _listener = UnixListener::bind(&other).unwrap();
    for version in Version::ALL {
        let ran = home.run(Some(version), &["--connect", path.to_str().unwrap()]);
        let said = text(&ran);
        assert!(said.contains("rows"), "{version:?} {said}");
        // Where the kernel closes sockets one by one, the others stay closed. Elsewhere it is said.
        if !said.contains("Sockets") {
            let ran = home.run(Some(version), &["--connect", other.to_str().unwrap()]);
            assert!(
                text(&ran).contains("refused:"),
                "{version:?} {}",
                text(&ran)
            );
        }
        assert!(
            version == Version::Nine || said.contains("Sockets"),
            "{version:?}"
        );
        let ran = home.sh(Some(version), "cat $H/.ssh/id_test");
        assert!(!ran.status.success(), "{version:?}");
    }
}

#[test]
fn another_program_is_ended_only_where_that_is_said() {
    let home = Home::new();
    // Signal 0 ends nothing and is judged like any other.
    let script = "kill -0 $ME";
    assert!(home.sh(None, script).status.success());
    for version in Version::ALL {
        let ran = home.sh(Some(version), script);
        let said = text(&ran).contains("Signals");
        assert_eq!(ran.status.success(), said, "{version:?}");
        assert!(version >= Version::Six || said, "{version:?}");
    }
}

#[test]
fn the_kernels_keyrings_and_the_way_round_the_filter_are_refused() {
    // `syscall` of perl, which every Debian and Ubuntu has; ENOSYS is 38.
    for (what, call) in [
        ("keyctl", libc::SYS_keyctl),
        ("add_key", libc::SYS_add_key),
        ("request_key", libc::SYS_request_key),
        ("io_uring_setup", libc::SYS_io_uring_setup),
    ] {
        let script = format!("perl -e 'syscall({call}, 0, 0, 0, 0, 0); exit($! == 38 ? 0 : 1)'");
        let home = Home::new();
        assert!(
            !home.sh(None, &script).status.success(),
            "{what}: gone without the rules"
        );
        works(&home, &script);
    }
}
