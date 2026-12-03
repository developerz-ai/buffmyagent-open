//! `buffmyagent db discover`: the databases listening on this machine, for the person to paste
//! into the web form. It prints and sends nothing.
//!
//! | Where | How it is told apart | Version |
//! |---|---|---|
//! | TCP `5432` on `127.0.0.1` and `::1` | Postgres answers an `SSLRequest` with `S` or `N` | needs a login: none |
//! | TCP `3306` on `127.0.0.1` and `::1` | MySQL greets first (protocol 10) | from the greeting |
//! | `.s.PGSQL.<port>` in `/var/run/postgresql`, `/run/postgresql`, `/tmp` | the name | none |
//! | `mysqld.sock` in `/var/run/mysqld`, `/run/mysqld`; `/tmp/mysql.sock` | the greeting | from the greeting |
//!
//! A socket is reported with whether it passes [`crate::socket`]'s checks; one that fails is
//! listed, with the check's cause, so the person knows why it cannot be used. A socket in a
//! world-writable directory (`/tmp`) is flagged: anyone on this machine could have put it there,
//! so it is offered only when its owner and its server are root or a database service account.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

/// How long one probe may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Where to look. [`Places::default`] is the table above.
#[derive(Clone, Debug)]
pub struct Places {
    /// Addresses and ports to try, each with the dialect expected there.
    pub tcp: Vec<(SocketAddr, &'static str)>,
    /// Directories that may hold `.s.PGSQL.<port>`.
    pub pg_dirs: Vec<PathBuf>,
    /// MySQL socket files.
    pub mysql_sockets: Vec<PathBuf>,
    /// The uids a socket may belong to besides root ([`crate::socket::system_service_uids`]).
    pub services: Vec<u32>,
}

impl Default for Places {
    fn default() -> Self {
        let at = |ip: IpAddr, port| SocketAddr::new(ip, port);
        let (v4, v6) = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
        Self {
            tcp: vec![
                (at(v4, 5432), "postgres"),
                (at(v6, 5432), "postgres"),
                (at(v4, 3306), "mysql"),
                (at(v6, 3306), "mysql"),
            ],
            pg_dirs: ["/var/run/postgresql", "/run/postgresql", "/tmp"]
                .map(PathBuf::from)
                .to_vec(),
            mysql_sockets: [
                "/var/run/mysqld/mysqld.sock",
                "/run/mysqld/mysqld.sock",
                "/tmp/mysql.sock",
            ]
            .map(PathBuf::from)
            .to_vec(),
            services: crate::socket::system_service_uids(),
        }
    }
}

/// One database found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Found {
    /// `postgres` or `mysql`.
    pub dialect: &'static str,
    /// `127.0.0.1:5432`, or `unix:<path>`: the binding host to paste.
    pub address: String,
    /// The server's version, when it says it without a login.
    pub version: Option<String>,
    /// Postgres over TCP: the server offers TLS.
    pub tls: Option<bool>,
    /// A socket that fails a check: why it cannot be used.
    pub refused: Option<String>,
    /// A socket in a directory anyone on this machine may write to.
    pub world_writable: bool,
}

/// The MySQL server version in a greeting packet: protocol 10, then a NUL-terminated string.
#[must_use]
pub fn mysql_version(packet: &[u8]) -> Option<String> {
    let payload = packet.get(4..)?;
    if payload.first() != Some(&10) {
        return None;
    }
    let text = payload.get(1..)?;
    let end = text.iter().position(|b| *b == 0)?;
    let version = std::str::from_utf8(text.get(..end)?).ok()?;
    let printable =
        !version.is_empty() && version.len() <= 64 && version.bytes().all(|b| b.is_ascii_graphic());
    printable.then(|| version.to_owned())
}

fn greeting(stream: &mut impl Read) -> Option<String> {
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).ok()?;
    mysql_version(buf.get(..n)?)
}

/// Postgres's answer to `SSLRequest`: `Some(true)` for `S`, `Some(false)` for `N`.
fn pg_tls(stream: &mut TcpStream) -> Option<bool> {
    let request = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    stream.write_all(&request).ok()?;
    let mut answer = [0u8; 1];
    stream.read_exact(&mut answer).ok()?;
    match answer[0] {
        b'S' => Some(true),
        b'N' => Some(false),
        _ => None,
    }
}

fn tcp(addr: SocketAddr, dialect: &'static str) -> Option<Found> {
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(PROBE_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(PROBE_TIMEOUT)).ok()?;
    let (version, tls) = match dialect {
        "mysql" => (Some(greeting(&mut stream)?), None),
        _ => (None, Some(pg_tls(&mut stream)?)),
    };
    Some(Found {
        dialect,
        address: addr.to_string(),
        version,
        tls,
        refused: None,
        world_writable: false,
    })
}

/// True when the directory holding `path` may be written by anyone (mode `o+w`).
fn world_writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.parent()
            .and_then(|dir| std::fs::metadata(dir).ok())
            .is_some_and(|meta| meta.permissions().mode() & 0o002 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn socket(path: &Path, dialect: &'static str, services: &[u32]) -> Found {
    let mut found = Found {
        dialect,
        address: format!("{}{}", crate::socket::UNIX_PREFIX, path.display()),
        version: None,
        tls: None,
        refused: None,
        world_writable: world_writable(path),
    };
    #[cfg(unix)]
    match crate::socket::open_trusting(path, services) {
        Ok(mut opened) => {
            if dialect == "mysql" {
                let _ = opened.stream.set_read_timeout(Some(PROBE_TIMEOUT));
                found.version = greeting(&mut opened.stream);
            }
        }
        Err(refusal) => found.refused = refusal.cause,
    }
    #[cfg(not(unix))]
    {
        let _ = services;
        found.refused = Some("Windows dials TCP only".to_owned());
    }
    found
}

fn pg_sockets(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(".s.PGSQL."))
                .is_some_and(|port| port.parse::<u16>().is_ok())
        })
        .collect();
    found.sort();
    found
}

/// Everything listening at `places`, in the table's order. Opens nothing but the probes.
#[must_use]
pub fn discover(places: &Places) -> Vec<Found> {
    let mut found: Vec<Found> = places
        .tcp
        .iter()
        .filter_map(|(addr, dialect)| tcp(*addr, dialect))
        .collect();
    for dir in &places.pg_dirs {
        let services = &places.services;
        found.extend(
            pg_sockets(dir)
                .iter()
                .map(|path| socket(path, "postgres", services)),
        );
    }
    for path in &places.mysql_sockets {
        if std::fs::symlink_metadata(path).is_ok() {
            found.push(socket(path, "mysql", &places.services));
        }
    }
    found
}

#[cfg(test)]
#[path = "discover_tests.rs"]
mod tests;
