//! The OAuth custody messages, v1 (`proto/oauth.v1.schema.json`): what the sidecar's
//! `/v1/oauth/{exchange,refresh,forget}` and the helper's tunnel hand [`super::exchange`],
//! [`super::refresh`] and [`super::forget`], and what those answer. Strict: every object refuses
//! a field it does not know. Answers carry references only, never a token.
//!
//! Field names are the app's (`packages/domain/src/gateway/ports.ts`, `TokenExchange`,
//! `ForgetTarget`, `SealedTokenRef`) in snake case; `104/13` maps them.

use bma_types::{ConnectionId, ItemId, OrgId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use bma_resolve::SecretControl;

use crate::egress::{Egress, ProxyRequest, Way};
use crate::message::WireItem;
use crate::schema::Uuid;
use crate::secret::WireRef;

/// `oauth.exchange`: one authorization code to trade at the token endpoint. No `Debug`: it
/// carries the code and the PKCE verifier.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExchangeRequest {
    /// Always `1`.
    pub v: u64,
    /// The org row's UUID.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// The connector the tokens are granted for and bound to.
    #[schemars(with = "Uuid")]
    pub connection: ConnectionId,
    /// One opaque id per sign-in attempt, `[A-Za-z0-9_-]{1,128}`: the sealed tokens are filed
    /// under it, so the attempt can be forgotten without the reference.
    pub attempt: String,
    /// The token endpoint, `https`. Dialed with a binding of exactly its host.
    pub token_endpoint: String,
    /// RFC 8707 `resource`: the upstream MCP server's URL. Its host is the access token's only
    /// host.
    pub resource: String,
    /// The authorization code.
    #[schemars(with = "String")]
    pub code: Zeroizing<String>,
    /// The PKCE verifier (RFC 7636).
    #[schemars(with = "String")]
    pub verifier: Zeroizing<String>,
    /// The redirect URI the code was issued to.
    pub redirect_uri: String,
    /// The client id: our client ID metadata document's URL, or one the person pasted.
    pub client_id: String,
    /// The connector's sealed item, sealed with the injection `oauth_access_token` (another is
    /// `X_SECRET_FORMAT_UNSUPPORTED`). Its sealed binding must be exactly the hosts and ports of
    /// `resource` and `token_endpoint` (plan step 4), exact names, no wildcard, no other host,
    /// else `X_SECRET_BINDING_MISMATCH` before the token endpoint is dialed. The person's vault
    /// wrote it, so the app cannot widen it. The set records its item and version; every
    /// `mcp_http` call on the connector must then carry this item, at that version or a later
    /// one whose binding is still exact, as `connection.secret.item` (in `items`), and its
    /// current tags are the call's.
    ///
    /// The guarantee is per org: the vault seals no connection id yet, so another item of the
    /// same org with exactly these hosts would pass. Sealing the connection id is a follow-up.
    pub binding: SealedRef,
    /// A confidential client's secret, when the client has one. Kept with the sealed set, so
    /// every later refresh and revocation authenticates with it too.
    #[serde(default)]
    pub client_secret: Option<ClientSecret>,
    /// Slice 20: the connector's way out, as on `ExecRequest`. Null: the executor's own address.
    #[serde(default)]
    pub egress: Option<Egress>,
    /// Slice 20: the connector's own proxy, with `egress.mode` `proxy`: the token endpoint is
    /// dialed through it. A proxy that fails refuses the exchange; direct only with
    /// `fallback_direct`, and then the answer says `proxy_fallback`.
    #[serde(default)]
    pub proxy: Option<ProxyRequest>,
    /// The sealed items the proxy's login needs, each at the version the app holds current.
    #[serde(default)]
    pub items: Vec<WireItem>,
}

/// A sealed item named by a message, with what the resolver needs to open it.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedRef {
    /// `bma://` text.
    pub reference: String,
    /// The sealed item.
    #[schemars(with = "Uuid")]
    pub item: ItemId,
    /// Revoked by a person.
    #[serde(default)]
    pub revoked: bool,
    /// Unix seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// The sealed items, each at the version the app holds current.
    pub items: Vec<WireItem>,
}

impl SealedRef {
    pub(crate) fn wire(&self) -> WireRef<'_> {
        WireRef {
            reference: &self.reference,
            item: self.item,
            control: SecretControl {
                revoked: self.revoked,
                expires_at: self.expires_at,
            },
            items: &self.items,
        }
    }
}

impl ClientSecret {
    pub(crate) fn wire(&self) -> WireRef<'_> {
        WireRef {
            reference: &self.reference,
            item: self.item,
            control: SecretControl {
                revoked: self.revoked,
                expires_at: self.expires_at,
            },
            items: &self.items,
        }
    }
}

/// How a confidential client authenticates at the token endpoint (RFC 6749 section 2.3.1, the
/// `token_endpoint_auth_method` of RFC 8414 metadata).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// `authorization: Basic` of the form-encoded client id and secret. The default, as RFC 8414
    /// makes it.
    #[default]
    ClientSecretBasic,
    /// `client_secret` in the form body.
    ClientSecretPost,
}

/// A confidential client's secret: a reference to a sealed item, resolved on the executor and
/// sent only to the token endpoint's host and port. The item is sealed with the injection
/// `oauth_access_token` (another is `X_SECRET_FORMAT_UNSUPPORTED`: a value sealed to go out as a
/// bearer or a header is never posted as a client secret) and without signed gates
/// (`X_HELPER_APPROVAL_REFUSED`: this message carries no proof). Its sealed binding must be
/// exactly that host and port (no wildcard, no other host), else `X_SECRET_BINDING_MISMATCH`;
/// per org, as for `binding`. Never answered, never in a refusal.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientSecret {
    /// `bma://`, `op://` or `bw://` text.
    pub reference: String,
    /// The sealed item behind it.
    #[schemars(with = "Uuid")]
    pub item: ItemId,
    /// Revoked by a person.
    #[serde(default)]
    pub revoked: bool,
    /// Unix seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// The sealed items: the secret's, and its adapter's for an `op://` or `bw://` reference.
    /// Each at the version the app holds current.
    pub items: Vec<WireItem>,
    /// How it is sent.
    #[serde(default)]
    pub method: ClientAuth,
}

/// `oauth.refresh`: refresh the set a reference names, now.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    /// Always `1`.
    pub v: u64,
    /// The org row's UUID.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// The connector.
    #[schemars(with = "Uuid")]
    pub connection: ConnectionId,
    /// What `exchange` answered.
    pub secret_ref: String,
    /// A new client secret (the client's was rotated): used for this refresh and kept with the
    /// set from then on. Absent: the one sealed with the set, if any.
    #[serde(default)]
    pub client_secret: Option<ClientSecret>,
    /// Slice 20: the connector's way out, as on `ExecRequest`. Null: the executor's own address.
    #[serde(default)]
    pub egress: Option<Egress>,
    /// Slice 20: the connector's own proxy, with `egress.mode` `proxy`: the token endpoint is
    /// dialed through it. A proxy that fails refuses the refresh; direct only with
    /// `fallback_direct`, and then the answer says `proxy_fallback`.
    #[serde(default)]
    pub proxy: Option<ProxyRequest>,
    /// The sealed items the proxy's login needs, each at the version the app holds current.
    #[serde(default)]
    pub items: Vec<WireItem>,
}

/// `oauth.forget`: destroy the set one reference or one attempt names, and only it. Exactly one
/// of `secret_ref` and `attempt`. Forgetting none is no error.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForgetRequest {
    /// Always `1`.
    pub v: u64,
    /// The org row's UUID.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// The connector.
    #[schemars(with = "Uuid")]
    pub connection: ConnectionId,
    /// What `exchange` answered.
    #[serde(default)]
    pub secret_ref: Option<String>,
    /// The sign-in attempt `exchange` was given.
    #[serde(default)]
    pub attempt: Option<String>,
    /// RFC 7009, from the authorization server's metadata. It must be on the token endpoint's
    /// host and port; one that is not, or that does not parse, is never dialed: the revocation is
    /// skipped (`revoked: false`) and the set is still forgotten.
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    /// Slice 20: the connector's way out, as on `ExecRequest`. Null: the executor's own address.
    #[serde(default)]
    pub egress: Option<Egress>,
    /// Slice 20: the connector's own proxy, with `egress.mode` `proxy`: the revocation endpoint
    /// is dialed through it. A proxy that fails means no revocation (the set is still
    /// forgotten, `revoked` false); direct only with `fallback_direct`, and then the answer
    /// says `proxy_fallback`.
    #[serde(default)]
    pub proxy: Option<ProxyRequest>,
    /// The sealed items the proxy's login needs, each at the version the app holds current.
    #[serde(default)]
    pub items: Vec<WireItem>,
}

/// What `exchange` and `refresh` answer: a reference, never a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenRef {
    /// `bma://oauth-<40 hex>`: what the connector row stores as `secret_ref`.
    pub secret_ref: String,
    /// Unix seconds when the access token expires, as the token endpoint said, else null.
    pub expires_at: Option<u64>,
    /// The scope the upstream granted, as it wrote it.
    pub scope: Option<String>,
    /// The proxy failed and the person's `fallback_direct` sent the token endpoint call direct.
    #[serde(default)]
    pub proxy_fallback: bool,
}

/// What `forget` answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Forgotten {
    /// A sealed set was there and is destroyed.
    pub forgotten: bool,
    /// The revocation endpoint accepted the revocation.
    pub revoked: bool,
    /// The proxy failed and the person's `fallback_direct` sent the revocation direct.
    #[serde(default)]
    pub proxy_fallback: bool,
}

/// The way out a message names: the same `egress`, `proxy` and `items` as `ExecRequest`.
macro_rules! way_of {
    ($($message:ty),+) => {$(
        impl $message {
            pub(crate) fn way(&self) -> Way<'_> {
                Way {
                    org: self.org,
                    connection: self.connection,
                    egress: self.egress,
                    proxy: self.proxy.as_ref(),
                    items: &self.items,
                }
            }
        }
    )+};
}

way_of!(ExchangeRequest, RefreshRequest, ForgetRequest);
