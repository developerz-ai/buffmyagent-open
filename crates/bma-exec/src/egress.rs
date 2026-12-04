//! `egress` and `proxy` (slice 20): which way out a call takes, and the connection's own proxy.
//! `ExecRequest` and the OAuth custody messages carry the same fields, read through one [`Way`].
//! The app (slice 13) routes by mode; the executor enforces it and never changes it: no fallback
//! to another mode is tried here, and a proxy that fails is a refusal unless the person set
//! `fallback_direct`.

use bma_types::ItemId;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::schema::Uuid;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use crate::egress_route::{Way, admit, hop, login, send};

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
