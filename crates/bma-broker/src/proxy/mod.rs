//! Bring your own proxy (104/20): a hop through the person's HTTP `CONNECT` or SOCKS5 proxy.
//!
//! The proxy's address is resolved, screened by [`Profile`](crate::Profile) and pinned like any
//! target; the target travels to it as a name, screened first by [`is_internal_name`]; TLS runs
//! end to end inside the tunnel with the target's name and the broker's own roots, so a proxy
//! that intercepts or answers for another host fails with `X_HOST_TLS`. A proxy login goes only
//! to the proxy and only over verified TLS. Failure is closed: `X_HOST_PROXY_UNREACHABLE` or
//! `X_HOST_PROXY_REFUSED`, and a direct dial only when the person set `fallback_direct`.

mod connect;
mod login;
pub mod preset;
mod route;
mod screen;
mod socks5;
mod username;

use std::fmt;

use bma_types::{Code, ItemId};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::binding::{Binding, HostPattern};
use crate::inject::Injection;
use crate::pool::ProxyKey;
use crate::secret::SecretBytes;
use crate::url::BoundUrl;

pub use crate::names::is_internal_name;
pub use connect::MAX_HEAD_BYTES;
pub(crate) use login::Login;
pub(crate) use route::{route, screen_proxy, tunnel};
pub(crate) use screen::screen_target;
pub use username::{
    MAX_LOGIN_BYTES, MAX_PARAM_BYTES, MAX_TEMPLATE_BYTES, ProxyParams, is_login_text, render,
};

/// The proxy protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    /// HTTP `CONNECT`, used only to tunnel.
    HttpConnect,
    /// SOCKS5, `CONNECT` only.
    Socks5,
}

/// A proxy's sealed login, resolved.
#[derive(Clone, Copy)]
pub struct ProxyLogin<'a> {
    /// `proxy_basic` or `socks5_userpass`, from the sealed item.
    pub injection: &'a Injection,
    /// The password.
    pub secret: &'a SecretBytes,
    /// The sealed binding: must admit the proxy's host and port.
    pub binding: &'a Binding,
    /// The sealed item.
    pub item: ItemId,
    /// The item version.
    pub version: u64,
}

/// What a caller knows about the proxy of one call.
pub struct ProxySpec<'a> {
    /// The proxy connection's id.
    pub id: String,
    /// The protocol.
    pub kind: ProxyKind,
    /// A DNS name or an IP literal, without brackets.
    pub host: String,
    /// The proxy's port.
    pub port: u16,
    /// Verified TLS to the proxy before anything else is written.
    pub tls_to_proxy: bool,
    /// The login, when the proxy has one.
    pub login: Option<ProxyLogin<'a>>,
    /// Username parameters.
    pub params: ProxyParams,
    /// The person allowed a direct dial when the proxy fails.
    pub fallback_direct: bool,
}

/// A checked proxy hop: what [`Broker::fetch_via`] dials through.
pub struct ProxyHop<'a> {
    id: String,
    kind: ProxyKind,
    endpoint: BoundUrl,
    tls: bool,
    binding: Binding,
    login: Option<Login<'a>>,
    item: Option<ItemId>,
    version: Option<u64>,
    fallback_direct: bool,
}

impl fmt::Debug for ProxyHop<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyHop")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint.authority())
            .field("tls", &self.tls)
            .field("login", &self.login.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> ProxyHop<'a> {
    /// Checks `spec`. Refusals: a host that is not a name or an IP literal
    /// ([`Code::HostUrlInvalid`]); a login without `tls_to_proxy` ([`Code::HostScheme`]); a
    /// login whose injection is not the one for `kind` ([`Code::SecretFormatUnsupported`]); a
    /// sealed binding that does not admit the proxy ([`Code::HostNotBound`]); parameters that
    /// break a rule ([`Code::BrokerRequestInvalid`]).
    pub fn new(spec: ProxySpec<'a>) -> Result<Self, Code> {
        let endpoint = endpoint(&spec.host, spec.port)?;
        let (login, binding, sealed) = match spec.login {
            Some(login) => {
                if !spec.tls_to_proxy {
                    return Err(Code::HostScheme);
                }
                let user = match (spec.kind, login.injection) {
                    (ProxyKind::HttpConnect, Injection::ProxyBasic { username })
                    | (ProxyKind::Socks5, Injection::Socks5Userpass { username }) => username,
                    _ => return Err(Code::SecretFormatUnsupported),
                };
                login.binding.check(&endpoint)?;
                let username = Zeroizing::new(render(user, &spec.params)?);
                let login_now = Login {
                    username,
                    secret: login.secret,
                };
                let sealed = (login.item, login.version);
                (Some(login_now), login.binding.clone(), Some(sealed))
            }
            None => {
                if spec.params != ProxyParams::default() {
                    return Err(Code::BrokerRequestInvalid);
                }
                let host = HostPattern::parse(&spec.host)?;
                (None, Binding::new(vec![host], vec![spec.port], false), None)
            }
        };
        Ok(Self {
            id: spec.id,
            kind: spec.kind,
            endpoint,
            tls: spec.tls_to_proxy,
            binding,
            login,
            item: sealed.map(|(item, _)| item),
            version: sealed.map(|(_, version)| version),
            fallback_direct: spec.fallback_direct,
        })
    }

    /// The proxy part of a pool key (104/19, step 10): the proxy connection's id, its login's
    /// item and version, and a digest of the route the tunnel is opened and authenticated on.
    /// A proxy without a login is version 0: sealed versions start at 1.
    #[must_use]
    pub fn pool_key(&self) -> ProxyKey {
        let kind: &[u8] = match self.kind {
            ProxyKind::HttpConnect => b"http_connect",
            ProxyKind::Socks5 => b"socks5",
        };
        let authority = self.endpoint.authority();
        let username = self.login.as_ref().map(|login| login.username.as_bytes());
        let mut route = Sha256::new();
        // Each part length-prefixed, so no two routes write the same bytes.
        for part in [
            kind,
            authority.as_bytes(),
            &[u8::from(self.tls)],
            &[u8::from(username.is_some())],
            username.unwrap_or_default(),
        ] {
            route.update((part.len() as u64).to_be_bytes());
            route.update(part);
        }
        ProxyKey {
            id: self.id.clone(),
            secret_version: self.version.unwrap_or(0),
            item: self.item,
            route: route.finalize().into(),
        }
    }

    /// The protocol.
    #[must_use]
    pub fn kind(&self) -> ProxyKind {
        self.kind
    }

    /// The person's `fallback_direct`.
    #[must_use]
    pub fn fallback_direct(&self) -> bool {
        self.fallback_direct
    }

    pub(crate) fn endpoint(&self) -> &BoundUrl {
        &self.endpoint
    }

    pub(crate) fn login(&self) -> Option<&Login<'a>> {
        self.login.as_ref()
    }
}

/// `https://<host>:<port>/`, parsed once, from a host that can only be a name or a literal.
fn endpoint(host: &str, port: u16) -> Result<BoundUrl, Code> {
    let literal = host.parse::<std::net::IpAddr>().ok();
    let name_like = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let text = match literal {
        Some(std::net::IpAddr::V6(ip)) => format!("https://[{ip}]:{port}/"),
        Some(std::net::IpAddr::V4(ip)) => format!("https://{ip}:{port}/"),
        None if name_like && !host.is_empty() && port > 0 => format!("https://{host}:{port}/"),
        None => return Err(Code::HostUrlInvalid),
    };
    let url = BoundUrl::parse(&text)?;
    if url.port() == port {
        Ok(url)
    } else {
        Err(Code::HostUrlInvalid)
    }
}
