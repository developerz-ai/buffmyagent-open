#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::TcpListener;
use std::thread;

use super::*;

fn greeting_packet(version: &str) -> Vec<u8> {
    let mut payload = vec![10];
    payload.extend_from_slice(version.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&[1, 0, 0, 0]);
    let len = payload.len() as u32;
    let mut packet = len.to_le_bytes()[..3].to_vec();
    packet.push(0);
    packet.extend(payload);
    packet
}

fn none() -> Places {
    Places {
        tcp: Vec::new(),
        pg_dirs: Vec::new(),
        mysql_sockets: Vec::new(),
        services: Vec::new(),
    }
}

#[test]
fn the_mysql_greeting_gives_the_version_and_nothing_else() {
    assert_eq!(
        mysql_version(&greeting_packet("8.4.3")).as_deref(),
        Some("8.4.3")
    );
    let mut wrong = greeting_packet("8.4.3");
    wrong[4] = 9;
    assert_eq!(mysql_version(&wrong), None);
    assert_eq!(mysql_version(&greeting_packet("8.4 \u{1b}[31m")), None);
    assert_eq!(mysql_version(&greeting_packet(&"9".repeat(100))), None);
    assert_eq!(mysql_version(&[0, 0, 0]), None);
    let mut open_ended = greeting_packet("8.4.3");
    open_ended.truncate(9);
    assert_eq!(mysql_version(&open_ended), None);
}

#[test]
fn listeners_are_told_apart_by_what_they_answer() {
    let mysql = TcpListener::bind("127.0.0.1:0").unwrap();
    let pg = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    // Bound and never listened on, held for the test: refused, and no other socket can take it.
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dead = held.local_addr().unwrap();
    let (my_addr, pg_addr) = (mysql.local_addr().unwrap(), pg.local_addr().unwrap());
    let silent_addr = silent.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = mysql.accept().unwrap();
        stream.write_all(&greeting_packet("8.4.3")).unwrap();
    });
    thread::spawn(move || {
        let (mut stream, _) = pg.accept().unwrap();
        let mut request = [0u8; 8];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request, [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
        stream.write_all(b"N").unwrap();
    });
    let places = Places {
        tcp: vec![
            (my_addr, "mysql"),
            (pg_addr, "postgres"),
            (silent_addr, "mysql"),
            (dead, "postgres"),
        ],
        ..none()
    };
    let found = discover(&places);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].version.as_deref(), Some("8.4.3"));
    assert_eq!(found[1].dialect, "postgres");
    assert_eq!(found[1].tls, Some(false));
    drop(silent);
}

#[cfg(target_os = "linux")]
#[test]
fn sockets_are_listed_with_their_check() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join(".s.PGSQL.5432");
    let _listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
    std::os::unix::fs::symlink(&real, dir.path().join(".s.PGSQL.5433")).unwrap();
    std::fs::write(dir.path().join(".s.PGSQL.x"), "").unwrap();
    let me = std::fs::metadata(&real).unwrap().uid();
    // This test's own uid stands for the database's service account.
    let places = Places {
        pg_dirs: vec![dir.path().canonicalize().unwrap()],
        services: vec![me],
        ..none()
    };
    let found = discover(&places);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].address.ends_with(".s.PGSQL.5432"));
    assert_eq!(found[0].refused, None, "{found:?}");
    assert!(!found[0].world_writable);
    assert!(found[1].refused.is_some(), "{found:?}");
    // The same socket in a world-writable directory, planted by a user who is not a database
    // service account: flagged, and never offered as usable.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
    let planted = discover(&Places {
        services: Vec::new(),
        ..places
    });
    assert!(planted[0].world_writable, "{planted:?}");
    if me != 0 {
        assert!(planted[0].refused.is_some(), "{planted:?}");
    }
}
