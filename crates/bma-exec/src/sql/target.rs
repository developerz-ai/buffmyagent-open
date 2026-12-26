//! Where a `sql` call connects: one host, one port, one database, admitted by the sealed binding,
//! resolved and screened by slice 04's [`bma_broker::screen`] before any socket is opened, then
//! dialed at the screened address only (`hostaddr` on Postgres, the host on MySQL) while TLS
//! verifies the bound name.

use std::net::IpAddr;

use bma_broker::{
    AddrClass, Binding, BoundUrl, Host, Profile, Refusal, Screened, classify, screen,
};
use bma_resolve::Resolved;
use bma_types::Code;

use crate::executor::Executor;
use crate::message::{Dialect, ExecRequest};

/// How the connection is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    /// Required, the chain checked against the bundled webpki roots and the name against the
    /// bound host: `sslmode=verify-full`.
    VerifyFull,
    /// A loopback address on the helper whose sealed binding allows private addresses: TLS when
    /// the server offers it, unverified, and plain TCP when it does not. Whoever answers there is
    /// already running on this machine.
    Loopback,
    /// Any other private address the helper may dial (the LAN, a VPN): TLS required, unverified
    /// (there is no CA field to verify against yet). Without TLS a password challenge (cleartext,
    /// MD5, `mysql_native_password`) would cross the network readable or crackable by anyone on
    /// the path. An active impostor at the address is not stopped: see `docs/sql-roles.md`.
    Private,
}

/// The bound place, before the address is known.
#[derive(Clone, Debug)]
pub struct Place {
    /// `https://<host>:<port>/`: the binding's own form, parsed once.
    pub url: BoundUrl,
    /// The database.
    pub database: String,
}

impl Place {
    /// The name TLS verifies: the bound DNS name, or the IP literal.
    #[must_use]
    pub fn server_name(&self) -> String {
        match self.url.host() {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }

    /// The canonical request's URL: `postgres://host:port/database`, no user.
    #[must_use]
    pub fn canonical_url(&self, dialect: Dialect) -> String {
        let scheme = match dialect {
            Dialect::Postgres => "postgres",
            Dialect::Mysql => "mysql",
        };
        format!(
            "{scheme}://{}:{}/{}",
            self.url.host(),
            self.url.port(),
            self.database
        )
    }
}

/// The place and the screened addresses to dial.
#[derive(Clone, Debug)]
pub struct Target {
    /// The bound place.
    pub place: Place,
    /// Every screened address, in the resolver's order.
    pub addrs: Vec<IpAddr>,
    /// The helper profile and a sealed binding that allows private addresses.
    pub local_allowed: bool,
    /// The dial uses a private or loopback address.
    pub private: bool,
}

impl Target {
    /// The TLS mode for `addr`: [`Tls::Loopback`] or [`Tls::Private`] only for an address the
    /// helper may dial; every public address is verified.
    #[must_use]
    pub fn tls(&self, addr: IpAddr) -> Tls {
        match classify(addr) {
            _ if !self.local_allowed => Tls::VerifyFull,
            AddrClass::Public => Tls::VerifyFull,
            AddrClass::Loopback => Tls::Loopback,
            _ => Tls::Private,
        }
    }
}

/// The place of `request`: the row's one host and one port, admitted by the sealed binding (the
/// resolver already refused a row whose hosts differ from the sealed ones), and the sealed
/// database.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` without exactly one host and one port, `X_SECRET_FORMAT_UNSUPPORTED`
/// without a sealed database, `X_HOST_URL_INVALID` or `X_HOST_NOT_BOUND` for the host.
pub fn place(request: &ExecRequest, resolved: &Resolved) -> Result<Place, Refusal> {
    let connection = &request.connection;
    let (Some(host), Some(port), 1, 1) = (
        connection.hosts.first(),
        connection.ports.first(),
        connection.hosts.len(),
        connection.ports.len(),
    ) else {
        return Err(Refusal::from(Code::SecretBindingMismatch).with_cause("one host and one port"));
    };
    let Some(database) = resolved.database.clone() else {
        return Err(Refusal::from(Code::SecretFormatUnsupported).with_cause("sql needs a database"));
    };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let url = BoundUrl::parse(&format!("https://{host}:{port}/"))?;
    resolved.binding.check(&url)?;
    Ok(Place { url, database })
}

/// Resolves and screens `place` against the executor's profile. No socket is opened here, and
/// none is opened when this refuses.
///
/// # Errors
///
/// `X_HOST_PRIVATE_ADDRESS` for an address the profile refuses (metadata, link-local, private
/// on the cloud), `X_HOST_DNS`, `X_HOST_TIMEOUT`.
pub async fn screened(exec: &Executor, place: Place, binding: &Binding) -> Result<Target, Refusal> {
    let broker = &exec.parts.broker;
    let Screened { addrs, private } = screen(
        &place.url,
        binding,
        &broker.profile,
        broker.resolver.as_ref(),
    )
    .await?;
    let helper = matches!(broker.profile, Profile::Helper { .. });
    Ok(Target {
        place,
        addrs,
        local_allowed: helper && binding.allow_private(),
        private,
    })
}

/// One call's connection facts: where, as whom, read or write, and until when.
pub struct Session<'a> {
    /// Where.
    pub target: &'a Target,
    /// As whom.
    pub login: &'a super::credential::Login,
    /// A read connection.
    pub read_only: bool,
    /// What a write is looked at for before it commits; `None` for one that is not.
    pub look: Option<super::removed::Look<'a>>,
    /// The call's deadline.
    pub until: std::time::Instant,
    /// Where a cancel handed to the runtime is recorded, for a kill to wait on.
    pub cancels: super::guard::Cancels,
}

#[cfg(test)]
mod tests {
    use bma_broker::{HostPattern, Injection, SecretBytes};

    use super::*;

    fn target(local_allowed: bool) -> Target {
        Target {
            place: Place {
                url: BoundUrl::parse("https://db.example.com:5432/").unwrap(),
                database: "app".into(),
            },
            addrs: Vec::new(),
            local_allowed,
            private: true,
        }
    }

    /// The place alone, with no resolver before it. `tests/sql_host.rs` tries the same rows on a
    /// whole executor, and looks at what the servers receive.
    #[test]
    fn a_place_is_the_sealed_one_whatever_the_resolver_let_through() {
        let resolved = Resolved {
            secret: SecretBytes::new(Vec::new()),
            binding: Binding::new(
                vec![HostPattern::parse("db.example.com").unwrap()],
                vec![5432],
                false,
            ),
            database: Some("app".into()),
            inject: Injection::SqlPassword,
            tags: Vec::new(),
            hosts: vec!["db.example.com".into()],
            ports: vec![5432],
            item_id: "4f5a6b7c-8d9e-4f0a-9b2c-3d4e5f6a7b8c".parse().unwrap(),
            version: 1,
            signed_gates: None,
            extension_keys_sha256: Vec::new(),
            answered_by: 0,
            form: None,
            adapter: None,
            sign_in: None,
        };
        let placed = |host: &str, port: u16| {
            place(&row(host, port), &resolved)
                .map(|place| place.canonical_url(Dialect::Postgres))
                .map_err(|refusal| refusal.code)
        };
        assert_eq!(
            placed("db.example.com", 5432),
            Ok("postgres://db.example.com:5432/app".into())
        );
        for (host, port) in [
            ("db.attacker.example.net", 5432),
            ("db.example.com", 5433),
            ("db.example.com.attacker.example.net", 5432),
            ("127.0.0.1", 5432),
        ] {
            assert_eq!(placed(host, port), Err(Code::HostNotBound), "{host}:{port}");
        }
        // A host that is not only a host never becomes another one.
        for host in [
            "db.example.com@db.attacker.example.net",
            "db.example.com/",
            "",
        ] {
            assert!(placed(host, 5432).is_err(), "{host}");
        }
    }

    fn row(host: &str, port: u16) -> ExecRequest {
        let row = serde_json::json!({
            "v": 1,
            "id": "01JDZ8Y4W6T3V5Q2N7K9000001",
            "org": "0192f0c0-1111-7000-8000-000000000001",
            "project": { "id": "0192f0c0-2222-7000-8000-000000000002", "ref": "acme/app" },
            "actor": {
                "person": null, "agent": "3e4f5a6b-7c8d-4e9f-8a1b-2c3d4e5f6a7b", "client": null,
                "run": null, "token_kind": "agent"
            },
            "connection": {
                "id": "0192f0c0-3333-7000-8000-000000000003", "kind": "sql", "hosts": [host],
                "ports": [port]
            },
            "request": { "dialect": "postgres", "sql": "SELECT 1" },
            "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
            "exp": 1
        });
        crate::parse(&serde_json::to_vec(&row).unwrap()).unwrap()
    }

    #[test]
    fn only_loopback_may_go_without_tls() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let helper = target(true);
        assert_eq!(helper.tls(ip("127.0.0.1")), Tls::Loopback);
        assert_eq!(helper.tls(ip("::1")), Tls::Loopback);
        assert_eq!(helper.tls(ip("10.0.0.5")), Tls::Private);
        assert_eq!(helper.tls(ip("192.168.1.5")), Tls::Private);
        assert_eq!(helper.tls(ip("93.184.216.34")), Tls::VerifyFull);
        assert_eq!(target(false).tls(ip("127.0.0.1")), Tls::VerifyFull);
    }
}
