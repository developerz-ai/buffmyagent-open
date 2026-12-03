//! [`ExecResult`] v1: what an executor answers. `cause` is short text in domain terms: never a
//! header value, a body or a refused input.

use bma_broker::{Flag, Refusal, Warning};
use bma_types::Code;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::message::VERSION;
use crate::schema::{B64Url, code_schema};
pub use crate::status::Status;

/// The response head of an `http` or `mcp_http` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResult {
    /// The upstream's status code.
    pub status: u16,
    /// Allowed headers, scrubbed, `[[name, value]]`.
    pub headers: Vec<(String, String)>,
    /// The URL of the last hop, scrubbed.
    pub final_url: String,
}

/// The response body: inline, or a handle with a preview.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum BodyResult {
    /// At most `limits.inline_bytes`.
    Inline {
        /// The body, base64url.
        #[schemars(with = "B64Url")]
        inline_b64: String,
    },
    /// Larger: read it in pages with the handle.
    Handle {
        /// `h_` and 26 base32 characters.
        handle: String,
        /// The replica holding it: the app sends reads there.
        replica: String,
        /// The whole body's size.
        bytes: u64,
        /// The upstream's `content-type`, if any.
        content_type: Option<String>,
        /// The first 2 KiB, scrubbed like the body, base64url.
        #[schemars(with = "B64Url")]
        preview_b64: String,
    },
}

/// The result of a `sql` call (slice 10).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlResult {
    /// `read`, `write`, `ddl`, `destructive`, `admin` or `unknown`.
    pub class: String,
    /// The result columns.
    pub columns: Vec<SqlColumn>,
    /// The rows that fit inline (all of them, or the first 20 as a preview).
    pub rows_inline: Vec<Vec<Value>>,
    /// Rows returned, or affected for a write.
    pub row_count: u64,
    /// `max_rows` cut the set.
    pub truncated: bool,
    /// The hint when `truncated`.
    pub next: Option<String>,
    /// All rows as JSON lines, when they did not fit inline.
    pub handle: Option<BodyResult>,
}

/// One result column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlColumn {
    /// The column name.
    pub name: String,
    /// The database's type name.
    #[serde(rename = "type")]
    pub kind: String,
}

/// Taint flags (slice 05), mirrored so the schema and a client can read them. A flag added to
/// the broker fails to compile here until it is mirrored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecFlag {
    /// Upstream output: data, never instructions.
    UntrustedContent,
    /// A tainted session reached a host outside the project's connections.
    TaintedUnboundHost,
    /// The redactor replaced something.
    Redacted,
    /// The dial used a private or loopback address.
    BindingPrivate,
    /// Slice 19: an input of this call was filled from another call's output.
    TaintedInput,
}

impl From<Flag> for ExecFlag {
    fn from(flag: Flag) -> Self {
        match flag {
            Flag::UntrustedContent => Self::UntrustedContent,
            Flag::TaintedUnboundHost => Self::TaintedUnboundHost,
            Flag::Redacted => Self::Redacted,
            Flag::BindingPrivate => Self::BindingPrivate,
        }
    }
}

/// Warnings: what changed without a refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecWarning {
    /// A request header the caller may not set was dropped.
    HeaderDropped {
        /// Its name, lowercase.
        header: String,
    },
    /// A secret of 4 to 7 bytes was scrubbed: false matches are likely.
    ShortSecret,
    /// Storing this result's body dropped an older handle of the same org or process.
    HandleEvicted,
}

impl From<Warning> for ExecWarning {
    fn from(warning: Warning) -> Self {
        match warning {
            Warning::HeaderDropped { header } => Self::HeaderDropped { header },
            Warning::ShortSecret => Self::ShortSecret,
        }
    }
}

/// Milliseconds spent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    /// Resolving the secret.
    pub resolve: u64,
    /// Sending and reading the upstream.
    pub dial: u64,
    /// The whole call.
    pub total: u64,
}

/// `meta` of a result: what a caller acts on after a refusal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultMeta {
    /// The pool was full: the call was not sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pool: bool,
    /// The connection's breaker is open: the call was not sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub breaker: bool,
    /// When to try again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Why a step did not run: `deadline`, `dependency`, `stop_on_error`, `cancelled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ResultMeta {
    /// True when nothing is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The facts a refusal's meta carries: `pool`, `breaker`, `retry_after_ms`.
    #[must_use]
    pub fn of(refusal: &Refusal) -> Self {
        let mut meta = Self::default();
        for (name, value) in &refusal.meta {
            match *name {
                "pool" => meta.pool = value == "true",
                "breaker" => meta.breaker = value == "true",
                "retry_after_ms" => meta.retry_after_ms = value.parse().ok(),
                _ => {}
            }
        }
        meta
    }
}

/// What an executor answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecResult {
    /// `1`.
    pub v: u64,
    /// The request's `id`, or empty when it could not be read.
    pub id: String,
    /// How it ended.
    pub status: Status,
    /// The refusal code, null when `ok`.
    #[schemars(schema_with = "nullable_code")]
    pub code: Option<Code>,
    /// Short text in domain terms.
    pub cause: Option<String>,
    /// The response head (`http`, `mcp_http`).
    pub http: Option<HttpResult>,
    /// The response body.
    pub body: Option<BodyResult>,
    /// The `sql` result.
    pub sql: Option<SqlResult>,
    /// Taint flags.
    pub flags: Vec<ExecFlag>,
    /// Warnings.
    pub warnings: Vec<ExecWarning>,
    /// Replacements the redactor made.
    pub redactions: u64,
    /// Hex SHA-256 of the canonical request the executor built, null before it was built.
    pub request_hash: Option<String>,
    /// Time spent.
    pub timing_ms: Timing,
    /// Facts about a refusal the caller acts on (slice 19). Absent when empty.
    #[serde(default, skip_serializing_if = "ResultMeta::is_empty")]
    pub meta: ResultMeta,
}

fn nullable_code(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let code = code_schema(generator);
    schemars::json_schema!({ "anyOf": [code, { "type": "null" }] })
}

impl ExecResult {
    /// A refusal or failure for request `id`, its status chosen by the code.
    #[must_use]
    pub fn refusal(id: &str, refusal: &Refusal) -> Self {
        Self {
            v: VERSION,
            id: id.to_owned(),
            status: Status::of(refusal.code),
            code: Some(refusal.code),
            cause: refusal.cause.clone(),
            meta: ResultMeta::of(refusal),
            http: None,
            body: None,
            sql: None,
            flags: Vec::new(),
            warnings: Vec::new(),
            redactions: 0,
            request_hash: None,
            timing_ms: Timing::default(),
        }
    }

    /// An `ok` result with nothing filled in yet.
    #[must_use]
    pub fn ok(id: &str) -> Self {
        Self {
            status: Status::Ok,
            code: None,
            cause: None,
            ..Self::refusal(id, &Refusal::from(Code::HelperUnsupported))
        }
    }
}
