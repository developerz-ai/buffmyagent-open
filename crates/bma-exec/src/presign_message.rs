//! The `s3_presign` kind's messages (104/28): the store's connector fields on the connection
//! ([`S3Connection`]), the kind request ([`PresignRequest`]) and what it answers
//! ([`PresignResult`]). Shared with the browser build, like every wire message, and strict.
//!
//! The URL a result carries is a capability: it is answered to the caller once, marked
//! `sensitive_url`, and never written to a log, an audit row or a metric. [`PresignAudit`] is
//! what those get instead: the bucket, the key's SHA-256, the method and the minutes.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::message::{ExecRequest, Kind};

/// `connection.s3`: the store, as 103's `s3` connector and its preset hold it. The region and
/// the access key id are not here: they are sealed with the secret (`aws_sigv4`, service `s3`),
/// so the cloud cannot point a key at another region or account.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct S3Connection {
    /// `host` or `host:port`: no scheme, path or user.
    pub endpoint: String,
    /// The connection's one bucket. A request for any other is refused.
    pub bucket: String,
    /// Every key is under it: empty, or ending in `/`.
    #[serde(default)]
    pub prefix: String,
    /// `https://<endpoint>/<bucket>/<key>`; false: `https://<bucket>.<endpoint>/<key>`.
    pub path_style: bool,
    /// The provider refuses a presigned `PUT` signed with `if-none-match: *` over an object that
    /// exists (`docs/s3-providers.md`). False, the default: no presigned `PUT` at all; uploads
    /// go through `exec` as a brokered `PUT`, gated as usual.
    #[serde(default)]
    pub create_only_enforced: bool,
    /// The provider refuses a body whose length differs from the signed `content-length`.
    /// Informational here: with false, 109 checks the size after the upload.
    #[serde(default)]
    pub size_enforced: bool,
    /// The person turned share links on for this bucket: a link may last up to 7 days.
    #[serde(default)]
    pub share_links: bool,
}

/// The methods a link may carry, schema only: the executor answers any other with
/// `X_HOST_METHOD_NOT_ALLOWED`.
#[derive(JsonSchema)]
#[allow(dead_code, clippy::upper_case_acronyms)]
enum PresignMethodSchema {
    GET,
    PUT,
    HEAD,
}

/// `request` for `s3_presign`: one object, one method.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresignRequest {
    /// `GET`, `PUT` or `HEAD`. `DELETE`, multipart and bucket calls go through `exec`.
    #[schemars(with = "PresignMethodSchema")]
    pub method: String,
    /// Must be the connection's bucket.
    pub bucket: String,
    /// One object key under the connection's prefix: no wildcard, no `..`, no empty segment.
    pub key: String,
    /// Lifetime: 1 to 60, or up to 10080 (7 days) with `share`.
    #[schemars(range(min = 1, max = 10080))]
    pub minutes: u64,
    /// `PUT` only, required: a `type/subtype` without parameters. Signed.
    #[serde(default)]
    pub content_type: Option<String>,
    /// `PUT` only, required: the exact body size, at most 5 GiB. Signed.
    #[serde(default)]
    pub content_length: Option<u64>,
    /// `PUT` only: lowercase hex SHA-256 of the body. Signed when given, else `UNSIGNED-PAYLOAD`.
    #[serde(default)]
    pub content_sha256: Option<String>,
    /// `GET` and `HEAD` only: signed as `response-content-disposition: attachment`.
    #[serde(default)]
    pub download_name: Option<String>,
    /// `PUT` only: replace an object that exists. Gated as destroying data; signed without
    /// `if-none-match: *` only once the gate passed.
    #[serde(default)]
    pub overwrite: bool,
    /// A share link: allowed only where the connection has `share_links`.
    #[serde(default)]
    pub share: bool,
}

/// What an audit row, a log line and a metric may say about a link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresignAudit {
    /// The bucket.
    pub bucket: String,
    /// Lowercase hex SHA-256 of the object key: the key itself can be a person's file name.
    pub key_sha256: String,
    /// `GET`, `PUT` or `HEAD`.
    pub method: String,
    /// The lifetime asked for.
    pub minutes: u64,
    /// A `PUT` that may replace an object.
    pub overwrite: bool,
}

/// `presign` of a result: the link and how to use it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PresignResult {
    /// The link, signature included. A capability: hand it to whoever moves the bytes, never to
    /// a log, an audit row or a metric. Its `Debug` prints a placeholder.
    pub url: String,
    /// Always true: `url` is a capability (the contract's marker for the app).
    pub sensitive_url: bool,
    /// Unix seconds at which the link stops working (the executor's clock).
    pub expires_at: u64,
    /// `[[name, value]]` the uploader must send exactly, lowercase, `host` excluded.
    pub headers_to_send: Vec<(String, String)>,
    /// The facts the app records instead of the link.
    pub audit: PresignAudit,
}

impl fmt::Debug for PresignResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignResult")
            .field("url", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("headers_to_send", &self.headers_to_send)
            .field("audit", &self.audit)
            .finish()
    }
}

/// The effect a gate reads for an `s3_presign` call, or `None` for another kind: `read` for
/// `GET` and `HEAD`, `write` for a create-only `PUT`, and `delete` for a `PUT` with `overwrite`,
/// so the destroying-data gate matches a link that can replace an object. A request that does
/// not parse counts as the worst, `delete` (the executor refuses it before any gate anyway).
#[must_use]
pub fn gate_effect(request: &ExecRequest) -> Option<&'static str> {
    if request.connection.kind != Kind::S3Presign {
        return None;
    }
    let parsed = PresignRequest::deserialize(&request.request);
    Some(match parsed {
        Ok(asked) if asked.method == "GET" || asked.method == "HEAD" => "read",
        Ok(asked) if asked.method == "PUT" && !asked.overwrite => "write",
        _ => "delete",
    })
}
