//! [`ExecResult`] v1: what an executor answers. `cause` is short text in domain terms: never a
//! header value, a body or a refused input.

use bma_broker::{Flag, Refusal, Warning};
use bma_types::Code;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::message::VERSION;
use crate::schema::{B64Url, code_schema};

/// How a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The call ran. An upstream 4xx or 5xx is `ok` with `http.status` set: the agent decides.
    Ok,
    /// A policy outcome: not bound, not granted, read only.
    Refused,
    /// A failure: a timeout, an unreachable host, a source that did not answer.
    Error,
}

impl Status {
    /// `refused` for a policy code, `error` for a failure. Exhaustive: a new code must choose.
    #[must_use]
    pub fn of(code: Code) -> Self {
        use Code::*;
        match code {
            HostDns
            | HostTls
            | HostTimeout
            | HostUnreachable
            | HostProxyUnreachable
            | SecretSourceUnavailable
            | SecretLocked
            | SqlTimeout
            | SqlConnect
            | HelperOffline
            | HelperTimeout
            | HelperBusy
            | HelperKeystoreUnavailable
            | BrokerDraining => Self::Error,
            CanonicalInvalid
            | HostUrlInvalid
            | HostScheme
            | HostNotBound
            | HostMethodNotAllowed
            | HostPathNotAllowed
            | HostPrivateAddress
            | HostRedirectUnbound
            | HostRedirectLimit
            | HostResponseTooLarge
            | HostProxyRefused
            | SecretNotFound
            | SecretRevoked
            | SecretExpired
            | SecretNotGranted
            | SecretBindingMismatch
            | SecretFormatUnsupported
            | SecretVersionConflict
            | SecretReferenceInvalid
            | SecretDecryptFailed
            | SecretValueInvalid
            | SecretPassphraseWeak
            | SecretEntryKeyStale
            | SqlUnparseable
            | SqlMultiStatement
            | SqlReadOnly
            | SqlDialect
            | BrokerRequestInvalid
            | BrokerRequestExpired
            | BrokerRequestReplayed
            | BrokerHandleNotFound
            | BrokerUnauthorized
            | BrokerBodyTooLarge
            | HelperRequired
            | HelperRevoked
            | HelperUpdateRequired
            | HelperUnsupported
            | HelperEnrolmentExpired
            | HelperEnrolmentInvalid
            | HelperPaused
            | HelperSandboxUnavailable
            | HelperMcpUnpinned
            | HelperApprovalRefused
            | HelperGateSignature
            | HelperKeyNotPinned
            | HelperPathRefused
            | HelperFrameTooLarge
            | HelperRunLimit
            | HelperGateSetBehind
            | HelperSignedOut
            | HelperSignInFailed
            | HelperRunHandleRefused => Self::Refused,
        }
    }
}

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
