//! `egress` and `proxy` (slice 20): which way out a call takes, and the connection's own proxy.
//! `ExecRequest` and the OAuth custody messages carry the same fields, read through one [`Way`].
//! The app (slice 13) routes by mode; the executor enforces it and never changes it: no fallback
//! to another mode is tried here, and a proxy that fails is a refusal unless the person set
//! `fallback_direct`.

use bma_broker::{
    Fetched, Profile, ProxyHop, ProxyKind, ProxyLogin, ProxyParams, ProxySpec, Refusal,
};
use bma_resolve::{Resolved, SecretControl};
use bma_types::{Code, ConnectionId, ItemId, OrgId};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::check::is_uuid;
use crate::executor::Executor;
use crate::http;
use crate::message::{ExecRequest, Kind, WireItem};
use crate::schema::Uuid;
use crate::secret::{WireRef, resolve_ungated};

/// `egress.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// From the cloud sidecar's address.
    Cloud,
    /// Through the person's PC companion (slice 24). Refused until it lands.
    Relay,
    /// The broker and keys on the person's own machine. The sidecar refuses it.
    Helper,
    /// Through `ExecRequest.proxy`, from whichever executor holds the secret.
    Proxy,
}

/// `ExecRequest.egress`.
#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// The mode the person chose for this connection, or the project's default.
    pub mode: EgressMode,
}

/// `proxy.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKindWire {
    /// HTTP `CONNECT`.
    HttpConnect,
    /// SOCKS5.
    Socks5,
}

/// `ExecRequest.proxy`: the proxy connection, as the app read it.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyRequest {
    /// The proxy connection's UUID: on the audit row, and in pool keys.
    #[schemars(with = "Uuid")]
    pub id: String,
    /// The protocol.
    pub kind: ProxyKindWire,
    /// A DNS name or an IP literal, without brackets.
    pub host: String,
    /// The proxy's port.
    pub port: u16,
    /// Verified TLS to the proxy. Required with a login.
    pub tls_to_proxy: bool,
    /// The login's sealed item (injection `proxy_basic` or `socks5_userpass`, bound to `host`
    /// and `port`, without signed gates), or null for a proxy without a login.
    #[serde(default)]
    pub secret: Option<ProxySecret>,
    /// Username parameters, from the provider preset.
    #[serde(default)]
    pub params: ParamsWire,
    /// True only when the person set it on the connection.
    #[serde(default)]
    pub fallback_direct: bool,
}

/// `proxy.secret`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxySecret {
    /// `bma://`, `op://` or `bw://` text.
    pub reference: String,
    /// The sealed item behind it, carried in `ExecRequest.items`.
    #[schemars(with = "Uuid")]
    pub item: ItemId,
    /// Revoked by a person.
    #[serde(default)]
    pub revoked: bool,
    /// Unix seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// `proxy.params`: each at most 64 bytes, no `:` and no control character.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParamsWire {
    /// The preset's template, `{user}`, `{country}`, `{session}`, `{minutes}`.
    #[serde(default)]
    pub username_template: Option<String>,
    /// `{country}`.
    #[serde(default)]
    pub country: Option<String>,
    /// `{session}`.
    #[serde(default)]
    pub session: Option<String>,
    /// `{minutes}`.
    #[serde(default)]
    pub minutes: Option<String>,
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// The way out one message asks for: an `ExecRequest`'s, or an OAuth custody message's, which
/// carry the same `egress`, `proxy` and `items` (the proxy login's sealed items).
#[derive(Clone, Copy)]
pub(crate) struct Way<'r> {
    pub org: OrgId,
    pub connection: ConnectionId,
    pub egress: Option<Egress>,
    pub proxy: Option<&'r ProxyRequest>,
    pub items: &'r [WireItem],
}

impl<'r> Way<'r> {
    /// `request`'s way out.
    pub(crate) fn of(request: &'r ExecRequest) -> Self {
        Self {
            org: request.org,
            connection: request.connection.id,
            egress: request.egress,
            proxy: request.proxy.as_ref(),
            items: &request.items,
        }
    }

    /// The rules every message obeys, before anything is resolved: the sidecar refuses
    /// `helper`, `relay` is not served yet, a proxy needs mode `proxy` (or `helper`, where the
    /// PC dials the proxy), its id is a UUID, and a login goes only over TLS. Answers the proxy
    /// when there is one.
    pub(crate) fn admit(&self, exec: &Executor) -> Result<Option<&'r ProxyRequest>, Refusal> {
        let mode = self.egress.map(|egress| egress.mode);
        let sidecar = matches!(exec.parts.broker.profile, Profile::Cloud { .. });
        match mode {
            Some(EgressMode::Relay) => {
                return Err(Refusal::from(Code::HelperUnsupported).with_cause("egress relay"));
            }
            Some(EgressMode::Helper) if sidecar => {
                return Err(Refusal::from(Code::HelperUnsupported).with_cause("egress helper"));
            }
            _ => {}
        }
        let Some(proxy) = self.proxy else {
            return match mode {
                Some(EgressMode::Proxy) => Err(invalid("proxy")),
                _ => Ok(None),
            };
        };
        if !matches!(mode, Some(EgressMode::Proxy | EgressMode::Helper)) {
            return Err(invalid("egress"));
        }
        // Part of every proxied pool key and of the audit row: a UUID, as the schema says.
        if !is_uuid(&proxy.id) {
            return Err(invalid("proxy.id"));
        }
        if proxy.secret.is_some() && !proxy.tls_to_proxy {
            return Err(Code::HostScheme.into());
        }
        Ok(Some(proxy))
    }

    /// The proxy's login, resolved from the message's sealed items like any other secret;
    /// `None` for a direct call or a proxy without a login.
    ///
    /// # Errors
    ///
    /// The resolver's refusals; `X_HELPER_APPROVAL_REFUSED` for a login under signed gates.
    pub(crate) async fn login(&self, exec: &Executor) -> Result<Option<Resolved>, Refusal> {
        let Some(secret) = self.proxy.and_then(|proxy| proxy.secret.as_ref()) else {
            return Ok(None);
        };
        let wire = WireRef {
            reference: &secret.reference,
            item: secret.item,
            control: SecretControl {
                revoked: secret.revoked,
                expires_at: secret.expires_at,
            },
            items: self.items,
        };
        Ok(Some(
            resolve_ungated(exec, self.org, self.connection, &wire).await?,
        ))
    }

    /// The broker's hop for the proxy and its resolved [`Way::login`]; `None` for a direct call.
    ///
    /// # Errors
    ///
    /// [`ProxyHop::new`]'s refusals.
    pub(crate) fn hop<'a>(
        &self,
        login: Option<&'a Resolved>,
    ) -> Result<Option<ProxyHop<'a>>, Refusal> {
        let Some(proxy) = self.proxy else {
            return Ok(None);
        };
        let params = &proxy.params;
        let spec = ProxySpec {
            id: proxy.id.clone(),
            kind: match proxy.kind {
                ProxyKindWire::HttpConnect => ProxyKind::HttpConnect,
                ProxyKindWire::Socks5 => ProxyKind::Socks5,
            },
            host: proxy.host.clone(),
            port: proxy.port,
            tls_to_proxy: proxy.tls_to_proxy,
            login: login.map(|resolved| ProxyLogin {
                injection: &resolved.inject,
                secret: &resolved.secret,
                binding: &resolved.binding,
                item: resolved.item_id,
                version: resolved.version,
            }),
            params: ProxyParams {
                username_template: params.username_template.clone(),
                country: params.country.clone(),
                session: params.session.clone(),
                minutes: params.minutes.clone(),
            },
            fallback_direct: proxy.fallback_direct,
        };
        ProxyHop::new(spec)
            .map(Some)
            .map_err(|code| Refusal::from(code).with_meta("hop", "proxy"))
    }
}

/// Admits `request`'s `egress` and `proxy` before anything is resolved ([`Way::admit`]); SQL
/// takes `socks5` only.
pub(crate) fn admit(exec: &Executor, request: &ExecRequest) -> Result<(), Refusal> {
    let Some(proxy) = Way::of(request).admit(exec)? else {
        return Ok(());
    };
    match request.connection.kind {
        Kind::Http | Kind::McpHttp => Ok(()),
        Kind::Sql if proxy.kind != ProxyKindWire::Socks5 => Err(invalid("proxy.kind")),
        // A known gap: sqlx dials its own socket, so a SOCKS5 tunnel needs a connector seam
        // there first. Until then SQL through a proxy is refused, never sent direct.
        Kind::Sql => Err(Refusal::from(Code::HelperUnsupported).with_cause("sql via proxy")),
        Kind::CfPublish | Kind::Imap => Err(Code::HelperUnsupported.into()),
    }
}

/// The login of `request`'s proxy ([`Way::login`]).
///
/// # Errors
///
/// The resolver's refusals.
pub(crate) async fn login(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<Option<Resolved>, Refusal> {
    Way::of(request).login(exec).await
}

/// The broker's hop for `request`'s proxy ([`Way::hop`]). Every exchange of the call goes
/// through it: the call's own, an MCP handshake, and an OAuth refresh at the token endpoint.
///
/// # Errors
///
/// [`ProxyHop::new`]'s refusals.
pub(crate) fn hop<'a>(
    request: &ExecRequest,
    login: Option<&'a Resolved>,
) -> Result<Option<ProxyHop<'a>>, Refusal> {
    Way::of(request).hop(login)
}

/// [`http::send`] through `request`'s own proxy, or direct. The login is resolved here, after
/// the target's binding admitted the URL, and goes to the proxy only.
///
/// # Errors
///
/// The resolver's, the hop's and the broker's refusals.
pub(crate) async fn send(
    exec: &Executor,
    request: &ExecRequest,
    prepared: &http::Prepared,
) -> Result<Fetched, Refusal> {
    let login = login(exec, request).await?;
    let hop = hop(request, login.as_ref())?;
    http::send(exec, request, prepared, hop.as_ref()).await
}
