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
    /// A loopback or private address on the helper whose sealed binding allows private
    /// addresses: TLS when the server offers it, unverified, and plain TCP when it does not.
    Local,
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
    /// The TLS mode for `addr`: [`Tls::Local`] only for a loopback or private address that the
    /// helper may dial; every public address is verified.
    #[must_use]
    pub fn tls(&self, addr: IpAddr) -> Tls {
        if self.local_allowed && classify(addr) != AddrClass::Public {
            Tls::Local
        } else {
            Tls::VerifyFull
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
    /// The call's deadline.
    pub until: std::time::Instant,
}
