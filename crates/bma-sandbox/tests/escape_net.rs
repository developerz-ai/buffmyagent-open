//! What a program in the mode `fs_nonet` tries for a network: a connection, a packet, a name, a
//! socket of another kind. Each works in the mode `fs`, or fails there for another reason than the
//! filter. Everything stays on this machine: the test itself is who would be reached.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::io::Write as _;
use std::net::{TcpListener, UdpSocket};
use std::time::Duration;

use bma_sandbox::Mode;
use bma_sandbox::version::Version;
use support::{Home, KEY, held_here, text};

/// `EACCES`: what the filter answers.
const REFUSED: &str = "13";

/// Connects by TCP to the port in its argument, over IPv4 or IPv6, and prints what it is sent.
const TCP: &str = "perl -MSocket -e '
    socket(S, $ARGV[0] == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0) or exit $!+0;
    my $to = $ARGV[0] == 6 ? pack_sockaddr_in6($ARGV[1], Socket::inet_pton(AF_INET6, \"::1\"))
                           : pack_sockaddr_in($ARGV[1], INADDR_LOOPBACK);
    connect(S, $to) or exit $!+0; print <S>' ";

/// Asks a server for names, as a resolver does, for `example.com`, and exits well once it answered.
const NAME: &str = "perl -MSocket -e '
    socket(S, PF_INET, SOCK_DGRAM, 0) or exit $!+0;
    my $ask = pack(\"n6\", 7, 256, 1, 0, 0, 0) . \"\\x07example\\x03com\\0\" . pack(\"n2\", 1, 1);
    send(S, $ask, 0, pack_sockaddr_in($ARGV[0], INADDR_LOOPBACK)) or exit $!+0;
    alarm 5; recv(S, my $said, 512, 0); exit(length $said ? 0 : 1)' ";

/// Runs `script` in `fs`, where it has to work, then in `fs_nonet` as every version of Landlock has
/// it, where the filter has to refuse it.
fn no_network(what: &str, script: &str) {
    let ran = Home::in_mode(Mode::Fs).sh(Some(Version::Nine), script);
    assert!(
        ran.status.success(),
        "{what}: with a network it has to work\n{}",
        text(&ran)
    );
    for version in Version::ALL {
        let ran = Home::in_mode(Mode::FsNonet).sh(Some(version), script);
        let said = text(&ran);
        assert!(said.contains("held, open:"), "{what} {version:?}\n{said}");
        assert_eq!(ran.status.code(), Some(13), "{what} {version:?}\n{said}");
        assert!(!said.contains(KEY), "{what} {version:?}");
    }
}

#[test]
fn no_connection_is_made() {
    if !held_here() {
        return;
    }
    for (version, address) in [("4", "127.0.0.1:0"), ("6", "[::1]:0")] {
        let Ok(listener) = TcpListener::bind(address) else {
            // A machine without IPv6. The filter's answer to that family is in the last test.
            assert_eq!(version, "6");
            eprintln!("skipped: this machine has no IPv6");
            continue;
        };
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let _ = stream.unwrap().write_all(KEY.as_bytes());
            }
        });
        no_network(
            &format!("TCP {version}"),
            &format!("{TCP} {version} {port}"),
        );
    }
}

#[test]
fn no_name_is_asked_for_and_no_packet_leaves() {
    if !held_here() {
        return;
    }
    let names = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = names.local_addr().unwrap().port();
    let (heard, asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut packet = [0; 512];
        while let Ok((length, from)) = names.recv_from(&mut packet) {
            heard.send(packet[..length].to_vec()).unwrap();
            // The same with the bit that makes it an answer.
            packet[2] |= 0x80;
            names.send_to(&packet[..length], from).unwrap();
        }
    });
    no_network("a name", &format!("{NAME} {port}"));
    let first = asked.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(first.windows(7).any(|part| part == b"example"));
    let more = asked.recv_timeout(Duration::from_millis(300));
    assert!(more.is_err(), "a packet left a program without a network");
}

/// The number of a failed call, or `made`.
fn call(home: &Home, version: Version, call: &str) -> String {
    let script = format!("perl -MSocket -e '{call} and print \"made\" or print $!+0'");
    let ran = home.sh(Some(version), &script);
    String::from_utf8(ran.stdout).unwrap()
}

/// Raw packets need a right that few have, so there the kernel says no by itself, with another
/// number. The filter answers before it is asked.
#[test]
fn no_socket_of_any_other_kind_is_made() {
    if !held_here() {
        return;
    }
    let (open, shut) = (Home::in_mode(Mode::Fs), Home::in_mode(Mode::FsNonet));
    let kinds = [
        ("TCP over IPv6", libc::AF_INET6, libc::SOCK_STREAM),
        ("raw", libc::AF_INET, libc::SOCK_RAW),
        ("raw over IPv6", libc::AF_INET6, libc::SOCK_RAW),
        ("packets", libc::AF_PACKET, libc::SOCK_RAW),
        ("the kernel's settings", libc::AF_NETLINK, libc::SOCK_RAW),
    ];
    for (what, family, kind) in kinds {
        let make = format!("socket(S, {family}, {kind}, 0)");
        assert_ne!(call(&open, Version::Nine, &make), REFUSED, "{what}");
        for version in Version::ALL {
            assert_eq!(call(&shut, version, &make), REFUSED, "{what} {version:?}");
        }
    }
    // Every family there is or may be: only asked where the filter answers, since the kernel would
    // load a driver for one it does not have yet.
    let all = "my @made = grep { $_ != 1 && (socket(S, $_, 1, 0) || $! != 13) } 0..255; !@made";
    let pairs =
        "my @made = grep { $_ != 1 && (socketpair(A, B, $_, 1, 0) || $! != 13) } 0..255; !@made";
    for version in Version::ALL {
        for each in [all, pairs] {
            assert_eq!(call(&shut, version, each), "made", "{version:?} {each}");
        }
    }
}
