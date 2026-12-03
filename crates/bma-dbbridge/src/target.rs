//! Which database targets a helper may reach that the cloud profile may not (`105/07` step 1),
//! and how each is encrypted.
//!
//! | Target | Needs | TLS |
//! |---|---|---|
//! | loopback TCP (`127.0.0.1`, `::1`) | sealed `allow_private` and the local mark | optional |
//! | Unix socket (`unix:<absolute path>`) | the same, and [`crate::socket`]'s checks | none (same machine) |
//! | private network address | the same | `verify-full`, or the person's "no TLS on my network" tick |
//! | public address | nothing more | `verify-full`, as the cloud |
//! | a name | what it resolves to, screened by the broker at dial time | by the address |
//!
//! Windows dials TCP only. The local mark is never in the request: [`local_marked`] reads
//! `local.json`, and the executor the daemon lends for a marked connection is the only one whose
//! broker admits a private address (`bma_broker::Profile::Helper`).

use std::net::IpAddr;
use std::path::PathBuf;

use bma_broker::{AddrClass, Profile, classify};
use bma_capability::Refusal;
use bma_egress::LocalMarks;
use bma_types::{Code, ConnectionId};
use serde::Serialize;

use crate::socket;

/// What a binding host names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `127.0.0.1`, `::1`.
    Loopback(IpAddr),
    /// A Unix socket.
    Unix(PathBuf),
    /// A private network address.
    Private(IpAddr),
    /// A public address.
    Public(IpAddr),
    /// A DNS name: its class is known once the broker resolved and screened it.
    Name(String),
}

/// How the connection to a target is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tls {
    /// Chain and name verified (`sslmode=verify-full`).
    VerifyFull,
    /// TLS when the server offers it: whoever answers runs on this machine.
    Optional,
    /// A Unix socket: nothing crosses a network.
    Local,
    /// The person ticked "no TLS on my network" for this connection, at this machine.
    NoneTicked,
}

/// The kind of `host` (a binding host as the connection row names it).
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a bad `unix:` path; `X_HELPER_UNSUPPORTED` for a socket on
/// Windows.
pub fn kind(host: &str) -> Result<Kind, Refusal> {
    if let Some(path) = socket::parse(host)? {
        if cfg!(windows) {
            return Err(Refusal::from(Code::HelperUnsupported).with_cause("Windows dials TCP only"));
        }
        return Ok(Kind::Unix(path));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    Ok(match bare.parse::<IpAddr>() {
        Ok(ip) => match classify(ip) {
            AddrClass::Loopback => Kind::Loopback(ip),
            AddrClass::Private => Kind::Private(ip),
            AddrClass::Public => Kind::Public(ip),
            // Metadata, link-local, reserved: never a database target.
            _ => return Err(Refusal::from(Code::HostPrivateAddress)),
        },
        Err(_) => Kind::Name(bare.to_ascii_lowercase()),
    })
}

/// True when the person marked `connection` local at this machine: the half of the rule the
/// cloud cannot set.
#[must_use]
pub fn local_marked(marks: &LocalMarks, connection: ConnectionId) -> bool {
    marks.is_marked(connection)
}

/// The broker profile a connection's calls run under on this helper.
#[must_use]
pub fn profile(marks: &LocalMarks, connection: ConnectionId) -> Profile {
    Profile::Helper {
        local_marked: local_marked(marks, connection),
    }
}

/// Admits `kind` for `connection`, given the sealed binding's `allow_private`, and says how it
/// is encrypted.
///
/// # Errors
///
/// `X_HOST_PRIVATE_ADDRESS` for a loopback, socket or private target when the sealed flag or the
/// local mark is missing.
pub fn admit(
    kind: &Kind,
    marks: &LocalMarks,
    connection: ConnectionId,
    allow_private: bool,
) -> Result<Tls, Refusal> {
    let local = local_marked(marks, connection) && allow_private;
    match kind {
        Kind::Public(_) | Kind::Name(_) => Ok(Tls::VerifyFull),
        _ if !local => Err(Refusal::from(Code::HostPrivateAddress)),
        Kind::Loopback(_) => Ok(Tls::Optional),
        Kind::Unix(_) => Ok(Tls::Local),
        Kind::Private(_) if marks.no_tls(connection) => Ok(Tls::NoneTicked),
        Kind::Private(_) => Ok(Tls::VerifyFull),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::str::FromStr;

    use super::*;

    const A: &str = "0192f0c0-3333-7000-8000-000000000001";

    fn marks(marked: bool, no_tls: bool) -> (tempfile::TempDir, LocalMarks) {
        let dir = tempfile::tempdir().unwrap();
        let id = ConnectionId::from_str(A).unwrap();
        if marked {
            bma_egress::local::add(dir.path(), &bma_egress::Mark::Connection(id)).unwrap();
        }
        if no_tls {
            bma_egress::local::set_no_tls(dir.path(), id, true).unwrap();
        }
        let marks = LocalMarks::load(dir.path());
        (dir, marks)
    }

    #[test]
    fn every_local_target_needs_both_halves() {
        let id = ConnectionId::from_str(A).unwrap();
        for host in [
            "127.0.0.1",
            "[::1]",
            "192.168.1.1",
            "10.0.0.5",
            "unix:/run/pg/.s.PGSQL.5432",
        ] {
            let kind = kind(host).unwrap();
            for (marked, sealed) in [(false, false), (true, false), (false, true)] {
                let (_dir, marks) = marks(marked, false);
                let refused = admit(&kind, &marks, id, sealed).unwrap_err();
                assert_eq!(refused.code, Code::HostPrivateAddress, "{host}");
            }
            let (_dir, marks) = marks(true, false);
            assert!(admit(&kind, &marks, id, true).is_ok(), "{host}");
        }
    }

    #[test]
    fn tls_by_target() {
        let id = ConnectionId::from_str(A).unwrap();
        let (_dir, marked) = marks(true, false);
        let tls = |host: &str, marks: &LocalMarks| admit(&kind(host).unwrap(), marks, id, true);
        assert_eq!(tls("127.0.0.1", &marked).unwrap(), Tls::Optional);
        assert_eq!(tls("192.168.1.1", &marked).unwrap(), Tls::VerifyFull);
        assert_eq!(tls("93.184.216.34", &marked).unwrap(), Tls::VerifyFull);
        assert_eq!(tls("db.example.com", &marked).unwrap(), Tls::VerifyFull);
        let (_dir, ticked) = marks(true, true);
        assert_eq!(tls("192.168.1.1", &ticked).unwrap(), Tls::NoneTicked);
        // The tick never weakens a public address.
        assert_eq!(tls("93.184.216.34", &ticked).unwrap(), Tls::VerifyFull);
    }

    #[test]
    fn metadata_and_bad_socket_paths_are_never_targets() {
        assert_eq!(
            kind("169.254.169.254").unwrap_err().code,
            Code::HostPrivateAddress
        );
        for bad in [
            "unix:relative",
            "unix:/a/../b",
            "unix:/a/./b",
            "unix:",
            "unix:/a/",
        ] {
            assert_eq!(
                kind(bad).unwrap_err().code,
                Code::HelperPathRefused,
                "{bad}"
            );
        }
        assert!(
            matches!(kind("DB.example.com").unwrap(), Kind::Name(name) if name == "db.example.com")
        );
    }

    #[test]
    fn the_profile_follows_the_mark_only() {
        let id = ConnectionId::from_str(A).unwrap();
        let (_dir, unmarked) = marks(false, false);
        assert_eq!(
            profile(&unmarked, id),
            Profile::Helper {
                local_marked: false
            }
        );
        let (_dir, marked) = marks(true, false);
        assert_eq!(profile(&marked, id), Profile::Helper { local_marked: true });
    }
}
