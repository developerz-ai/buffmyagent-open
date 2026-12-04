//! [`ExecRequest`] v1: the one message both executors accept (the sidecar over HTTP, the helper
//! over its tunnel). Strict: every object refuses a field it does not know.
//!
//! Plan 104 owns this file and `proto/exec.v1.schema.json`. A new connection kind is one
//! coordinated pull request that adds its own `src/<kind>.rs` and its request shape here.

use bma_broker::{LimitsInput, Scope};
use bma_types::{ConnectionId, ItemId, OrgId, ProjectRef};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::egress::{Egress, ProxyRequest};
use crate::schema::{
    B64Url, LimitsSchema, ProjectRefSchema, RequestUlid, ScopeSchema, Uuid, b64, opaque,
};

/// The message version this crate speaks.
pub const VERSION: u64 = 1;

/// The kind of a connection: which module runs the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An HTTP API (slice 09).
    Http,
    /// A Postgres or MySQL database (slice 10).
    Sql,
    /// An upstream MCP server over HTTP (slice 11).
    McpHttp,
    /// Reserved for `108/25`: answers `X_HELPER_UNSUPPORTED` until that plan lands it.
    CfPublish,
    /// Reserved for `110/04`: answers `X_HELPER_UNSUPPORTED` until that plan lands it.
    Imap,
}

/// One call, as the app or the tunnel hands it to an executor.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    /// Always `1`. Another value is refused before the rest is read.
    pub v: u64,
    /// A 26-character ULID: the idempotency key of the executor's replay record.
    #[schemars(with = "RequestUlid")]
    pub id: String,
    /// The org row's UUID. Every sealed item must belong to it.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// The project of the call.
    pub project: Project,
    /// Who asked, for attribution and the canonical request.
    pub actor: Actor,
    /// The connection row, as the app read it.
    pub connection: Connection,
    /// Every sealed item the call may open: the connection's, its fallbacks' and adapters'.
    #[serde(default)]
    pub items: Vec<WireItem>,
    /// The kind's own request: [`HttpRequest`], [`SqlRequest`] or the `mcp_http` exchange.
    #[schemars(with = "opaque::KindRequest")]
    pub request: Value,
    /// Byte caps and timers; a missing value takes the default, a value over the ceiling the
    /// ceiling.
    #[serde(default)]
    #[schemars(with = "LimitsSchema")]
    pub limits: LimitsInput,
    /// The session already read untrusted content: input to the taint flags.
    #[serde(default)]
    pub session_tainted: bool,
    /// The consent the client relayed. Read by the gate hook.
    #[serde(default)]
    pub consent: Consent,
    /// An approval proof (type owned by `106/01`, verified by `105/05`). Opaque here. The cloud
    /// sidecar reads one more member, `keys`: up to 10 P-256 public keys (SPKI DER, base64url). A
    /// signature on a managed secret's signed gate counts only if its key is there and listed.
    #[serde(default)]
    #[schemars(with = "Option<opaque::Object>")]
    pub approval: Option<Value>,
    /// Slice 19: this call is item `index` of a bulk call whose request hashes are `hashes`.
    #[serde(default)]
    pub bulk: Option<crate::bulk::Bulk>,
    /// Slice 20: the way out the person chose. Null: the executor's own address.
    #[serde(default)]
    pub egress: Option<Egress>,
    /// Slice 20: the connection's own proxy, with `egress.mode` `proxy` (or `helper`, where the
    /// PC dials it). Never silently skipped: a proxy that fails is a refusal.
    #[serde(default)]
    pub proxy: Option<ProxyRequest>,
    /// Slice 19, steps: an input of this call came from another call's output.
    #[serde(default)]
    pub tainted_input: bool,
    /// 16 random bytes, base64url without padding: enters the canonical request.
    pub nonce: String,
    /// Unix seconds after which the call and any approval of it are void.
    pub exp: u64,
}

/// The project: its UUID for the canonical request, its slugs for people.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// The project row's UUID.
    #[schemars(with = "Uuid")]
    pub id: String,
    /// `<org-slug>/<project-slug>`.
    #[schemars(with = "ProjectRefSchema")]
    #[serde(rename = "ref")]
    pub slug: ProjectRef,
}

/// The token kinds that reach an executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// An OAuth client of a person.
    Client,
    /// A person's API token.
    Api,
    /// An agent's token.
    Agent,
}

/// Attribution, per the contracts. The canonical actor is the agent when there is one, else the
/// person.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// The person's user UUID.
    #[schemars(with = "Option<Uuid>")]
    pub person: Option<String>,
    /// The agent definition's UUID, or null.
    #[schemars(with = "Option<Uuid>")]
    pub agent: Option<String>,
    /// The OAuth client id, or null.
    pub client: Option<String>,
    /// The run's UUID, or null.
    #[schemars(with = "Option<Uuid>")]
    pub run: Option<String>,
    /// The kind of token the call came in with.
    pub token_kind: TokenKind,
    /// The grant the call runs under, or null: `cancel { grant }` stops its work (slice 19).
    #[serde(default)]
    #[schemars(with = "Option<Uuid>")]
    pub grant: Option<String>,
}

/// The connection row. Its hosts and scope come from the cloud and can only narrow what the
/// sealed binding admits.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// The connection's UUID.
    #[schemars(with = "Uuid")]
    pub id: ConnectionId,
    /// Which module runs the call.
    pub kind: Kind,
    /// Methods, path prefixes and mode.
    #[serde(default)]
    #[schemars(with = "ScopeSchema")]
    pub scope: Scope,
    /// The hosts the row names. With a secret, compared with the sealed binding; without one,
    /// the only binding there is.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// The row's ports, for a connection with no secret. Empty: 443.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// A connection with no hosts at all is an open fetch (plan 109) and says so here.
    #[serde(default)]
    pub open: bool,
    /// The secret, or null for a public API.
    #[serde(default)]
    pub secret: Option<SecretSpec>,
}

/// `connection.secret`: the reference and the controls the executor checks again.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    /// `bma://`, `op://` or `bw://` text. Display metadata: the sealed item is what counts.
    pub reference: String,
    /// The sealed item behind it.
    #[schemars(with = "Uuid")]
    pub item: ItemId,
    /// Tried in order when the one before answered `X_SECRET_SOURCE_UNAVAILABLE`.
    #[serde(default)]
    pub fallback: Vec<FallbackRef>,
    /// Revoked by a person.
    #[serde(default)]
    pub revoked: bool,
    /// Unix seconds.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// One fallback reference.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FallbackRef {
    /// The reference text.
    pub reference: String,
    /// The sealed item behind it.
    #[schemars(with = "Uuid")]
    pub item: ItemId,
}

/// Which vault sealed an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Vault {
    /// The private vault: opens only on a helper.
    Private,
    /// The managed vault: opens only in the sidecar.
    Managed,
}

/// One sealed item version. Binary fields are base64url without padding. A `managed` item is its
/// envelope alone: `wrap`, `signer` and `signature` are not read for it (its key is read from
/// the key store at the path the active pointer names). A `private` item needs all three.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WireItem {
    /// The item.
    #[schemars(with = "Uuid")]
    pub item_id: ItemId,
    /// Its version, from 1.
    pub version: u64,
    /// Which vault sealed it.
    pub vault: Vault,
    /// The item ciphertext (private), or the managed envelope.
    #[serde(with = "b64")]
    #[schemars(with = "B64Url")]
    pub ciphertext: Vec<u8>,
    /// Private: the key wrap for this executor.
    #[serde(with = "b64", default)]
    #[schemars(with = "B64Url")]
    pub wrap: Vec<u8>,
    /// Private: the writer's signing public key, 65 bytes.
    #[serde(with = "b64", default)]
    #[schemars(with = "B64Url")]
    pub signer: Vec<u8>,
    /// Private: the writer's signature over this version.
    #[serde(with = "b64", default)]
    #[schemars(with = "B64Url")]
    pub signature: Vec<u8>,
}

/// The consent the client relayed.
#[derive(Clone, Copy, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    /// `confirmed_by_user: true` on the call.
    #[serde(default)]
    pub confirmed_by_user: bool,
    /// A person was at the client when it was sent.
    #[serde(default)]
    pub attended: bool,
}

/// `request` for `http` and `mcp_http`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpRequest {
    /// Upper case.
    pub method: String,
    /// The full URL. Parsed once.
    pub url: String,
    /// `[[name, value]]`, in order.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// The body, base64url, or null. Refused (`body_shape`) on a `GET`, `HEAD` or `OPTIONS`.
    #[serde(default)]
    pub body_b64: Option<String>,
}

/// The SQL dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, JsonSchema, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    /// PostgreSQL.
    Postgres,
    /// MySQL.
    Mysql,
}

/// `request` for `sql`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlRequest {
    /// The dialect.
    pub dialect: Dialect,
    /// The caller's exact text: one statement.
    pub sql: String,
    /// Bound parameters, in order, each `{ "t": "<type>", "v": "<text>" | null }`: the canonical
    /// request's own form, so the approved hash and the bound values come from the same text.
    #[serde(default)]
    pub params: Vec<crate::sql::Param>,
    /// Default 1000, ceiling 100000.
    #[serde(default)]
    pub max_rows: Option<u64>,
}
