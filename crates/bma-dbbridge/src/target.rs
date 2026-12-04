//! Which database targets a helper may reach that the cloud profile may not (`105/07` step 1),
//! and how each is encrypted, as `bma-exec`'s SQL target enforces it today.
//!
//! | Target | Needs | TLS, as enforced |
//! |---|---|---|
//! | loopback TCP (`127.0.0.1`, `::1`) | sealed `allow_private` and the local mark naming that host | when offered, unverified (`optional`) |
//! | Unix socket (`unix:<absolute path>`) | refused by `db.probe` while `bma-exec` dials TCP only; [`crate::socket`] holds the checks | none (same machine) |
//! | private network address | sealed `allow_private` and the local mark naming that host | required, unverified (`required-unverified`): no CA field yet |
//! | public address | nothing more | `verify-full`, as the cloud |
//! | a name | what it resolves to, screened by the broker at dial time | by the address it resolved to |
//!
//! The person's "no TLS on my network" tick (`local tls off`) is recorded and shown, and changes
//! nothing yet: the executor requires TLS on every private address. The TLS a probe reports is
//! read from the screened target, never from how the binding host looks.
//!
//! Windows dials TCP only. The local mark is never in the request: `local.json` is read on every
//! call, and the executor the daemon lends for a connection marked with hosts is the only one
//! whose broker admits a private address (`bma_broker::Profile::Helper`).

use std::net::IpAddr;
use std::path::PathBuf;

use bma_broker::{AddrClass, Profile, classify};
use bma_capability::Refusal;
use bma_egress::LocalMarks;
use bma_types::{Code, ConnectionId};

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

/// The kind of `host` (a binding host as the connection row names it).
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a bad `unix:` path; `X_HELPER_UNSUPPORTED` for a socket on
/// Windows.
pub fn kind(host: &str) -> Result<Kind, Refusal> {
    // Windows has no Unix socket to dial: every `unix:` host is unsupported, whatever its path
    // (a Unix absolute path is not absolute there).
    if cfg!(windows) && host.starts_with(socket::UNIX_PREFIX) {
        return Err(Refusal::from(Code::HelperUnsupported).with_cause("Windows dials TCP only"));
    }
    if let Some(path) = socket::parse(host)? {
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

/// The broker profile `Host::executor` lends `connection` on this helper: local only for a
/// connection marked with at least one host ([`LocalMarks::lends_local`]).
#[must_use]
pub fn profile(marks: &LocalMarks, connection: ConnectionId) -> Profile {
    Profile::Helper {
        local_marked: marks.lends_local(connection),
    }
}

/// The TLS words a probe answers, for the mode `bma-exec` used.
#[must_use]
pub const fn tls_word(tls: bma_exec::sql::Tls) -> &'static str {
    match tls {
        bma_exec::sql::Tls::Loopback => "optional",
        bma_exec::sql::Tls::Private => "required-unverified",
        bma_exec::sql::Tls::VerifyFull => "verify-full",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::str::FromStr;

    use super::*;

    const A: &str = "0192f0c0-3333-7000-8000-000000000001";

    fn marks(hosts: Option<&[&str]>) -> (tempfile::TempDir, LocalMarks) {
        let dir = tempfile::tempdir().unwrap();
        let key = bma_approval::sealed::MacKey::new([7; 32]);
        let _seal = bma_egress::seal::open_in(dir.path(), key).unwrap();
        let id = ConnectionId::from_str(A).unwrap();
        if let Some(hosts) = hosts {
            let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
            bma_egress::local::add(dir.path(), id, &hosts).unwrap();
        }
        let marks = LocalMarks::load(dir.path());
        (dir, marks)
    }

    #[test]
    fn the_reported_tls_is_the_enforced_one() {
        use bma_exec::sql::Tls;
        assert_eq!(tls_word(Tls::Loopback), "optional");
        assert_eq!(tls_word(Tls::Private), "required-unverified");
        assert_eq!(tls_word(Tls::VerifyFull), "verify-full");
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
    fn the_profile_needs_a_mark_with_hosts() {
        let id = ConnectionId::from_str(A).unwrap();
        let plain = Profile::Helper {
            local_marked: false,
        };
        let (_dir, unmarked) = marks(None);
        assert_eq!(profile(&unmarked, id), plain);
        let (_dir, bare) = marks(Some(&[]));
        assert_eq!(profile(&bare, id), plain);
        let (_dir, marked) = marks(Some(&["127.0.0.1"]));
        assert_eq!(profile(&marked, id), Profile::Helper { local_marked: true });
    }
}
