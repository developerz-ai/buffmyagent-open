//! [`Need`]: what one call needs from its [`CapabilitySet`], and the set's answer (104/23). The
//! native executor and the WebAssembly core list a call's needs and ask the same function.

use std::time::Duration;

use crate::addr::{AddrClass, classify};
use crate::capability::{Capability, CapabilitySet, PrivateTargets};
use crate::error::Refusal;
use crate::inject::Injection;
use crate::limits::Limits;
use crate::names::is_internal_name;
use crate::url::{BoundUrl, Host};

/// Something one call needs. The executor lists them from the request; the set decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need<'a> {
    /// The connection's kind, `http`, `sql`, `mcp_http`, ...
    Kind(&'a str),
    /// An `mcp_http` event stream read for up to this long.
    EventStream(Duration),
    /// A target that is an IP literal.
    IpLiteral,
    /// A loopback or private target: a private literal or an internal name.
    PrivateTarget,
    /// The connection's own proxy.
    ProxyHop,
    /// A way out, by `egress.mode`.
    Egress(&'a str),
    /// A sealed injection, by its `kind` tag.
    Injection(&'a str),
    /// A request header, by lowercase name, that the set may refuse.
    Header(&'a str),
    /// A client certificate.
    ClientCertificate,
    /// A vendor adapter, by reference scheme (`op`, `bw`).
    VendorAdapter(&'a str),
    /// A connection or session pool.
    Pool,
    /// A watch.
    Watch,
    /// `exec.batch`.
    Batch,
}

impl CapabilitySet {
    /// Whether this set admits `need`, or the row that refuses it.
    pub fn admits(&self, need: &Need<'_>) -> Result<(), Capability> {
        let (admitted, row) = match *need {
            Need::Kind(kind) => (self.kinds.contains(&kind), Capability::Kinds),
            Need::EventStream(wanted) => (
                self.event_stream_max.is_none_or(|max| wanted <= max),
                Capability::EventStreams,
            ),
            Need::IpLiteral => (self.address_pinning, Capability::AddressPinning),
            Need::PrivateTarget => (
                self.private_targets != PrivateTargets::No,
                Capability::PrivateTargets,
            ),
            Need::ProxyHop => (self.proxy_hop, Capability::ProxyHop),
            Need::Egress(mode) => (self.egress_modes.contains(&mode), Capability::EgressModes),
            Need::Injection(kind) => (
                self.injection_kinds.contains(&kind),
                Capability::InjectionKinds,
            ),
            Need::Header("user-agent") => (self.user_agent, Capability::UserAgent),
            Need::Header(name) => (
                !self.browser_header_rules || !browser_forbidden(name),
                Capability::BrowserHeaderRules,
            ),
            Need::ClientCertificate => (self.client_certificates, Capability::ClientCertificates),
            Need::VendorAdapter(scheme) => (
                self.vendor_adapters.contains(&scheme),
                Capability::VendorAdapters,
            ),
            Need::Pool => (self.pools, Capability::Pools),
            Need::Watch => (self.watches, Capability::Watches),
            Need::Batch => (self.batches, Capability::Batches),
        };
        if admitted { Ok(()) } else { Err(row) }
    }

    /// Checks every need in order. The first refused one answers `X_HELPER_UNSUPPORTED` with
    /// `meta.capability`.
    ///
    /// # Errors
    ///
    /// [`Capability::refusal`] of the first row that refuses.
    pub fn check(&self, needs: &[Need<'_>]) -> Result<(), Refusal> {
        needs
            .iter()
            .try_for_each(|need| self.admits(need).map_err(Capability::refusal))
    }

    /// `limits` under this set's response caps: the byte cap and the time cap, never raised.
    #[must_use]
    pub fn clamp(&self, mut limits: Limits) -> Limits {
        limits.max_response_bytes = limits.max_response_bytes.min(self.response_max_bytes);
        if let Some(max) = self.response_max_time {
            limits.deadline = limits.deadline.min(max);
        }
        limits
    }
}

/// What a target needs before any name is resolved: an IP literal, and a private one, or an
/// internal name. Without pinning, these are the only address facts an executor can know.
#[must_use]
pub fn target_needs<'a>(url: &BoundUrl) -> Vec<Need<'a>> {
    match url.host() {
        Host::Ip(ip) if classify(*ip) == AddrClass::Public => vec![Need::IpLiteral],
        Host::Ip(_) => vec![Need::PrivateTarget, Need::IpLiteral],
        Host::Name(name) if is_internal_name(name) => vec![Need::PrivateTarget],
        Host::Name(_) => Vec::new(),
    }
}

/// Request header names a script may not set (the Fetch standard's forbidden request headers,
/// lowercase): the browser would drop them, so the call is refused instead.
pub const BROWSER_FORBIDDEN: [&str; 21] = [
    "accept-charset",
    "accept-encoding",
    "access-control-request-headers",
    "access-control-request-method",
    "connection",
    "content-length",
    "cookie",
    "cookie2",
    "date",
    "dnt",
    "expect",
    "host",
    "keep-alive",
    "origin",
    "referer",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
];

/// True for a header the browser forbids a script to set: [`BROWSER_FORBIDDEN`], `proxy-*`,
/// `sec-*`, and the method override headers.
#[must_use]
pub fn browser_forbidden(name: &str) -> bool {
    BROWSER_FORBIDDEN.contains(&name)
        || name.starts_with("proxy-")
        || name.starts_with("sec-")
        || matches!(
            name,
            "x-http-method" | "x-http-method-override" | "x-method-override"
        )
}

impl Injection {
    /// The kind, as the capability table spells it: who can send one Basic login can send the other.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Injection::Bearer => "bearer",
            Injection::Basic { .. } | Injection::BasicPair { .. } => "basic",
            Injection::Header { .. } => "header",
            Injection::Query { .. } => "query",
            Injection::AwsSigv4 { .. } => "aws_sigv4",
            Injection::OauthAccessToken => "oauth_access_token",
            Injection::SqlPassword => "sql_password",
            Injection::Xoauth2 => "xoauth2",
            Injection::Env { .. } => "env",
            Injection::ProxyBasic { .. } => "proxy_basic",
            Injection::Socks5Userpass { .. } => "socks5_userpass",
            Injection::Rules => "rules",
        }
    }
}
