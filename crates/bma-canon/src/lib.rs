//! The canonical request: the fields an approval binds to, their RFC 8785 text and its SHA-256
//! hash. Twelve are always there; `secrets` on every call that uses one.
//!
//! The executor builds the request from the call it is about to send ([`http_request`],
//! [`sql_request`], [`mcp_request`]), never from what it was told the call is. A verifier reads
//! one with [`CanonicalRequest::from_json_text`]. Both check every rule and refuse with a
//! [`Fault`] ([`bma_types::Code::CanonicalInvalid`]); neither repairs anything.
//!
//! `vectors/canonical-request.json` is the contract with the five other implementations, and
//! the TypeScript reference in the product repository decided every rule this crate ports. The
//! rule of `secrets` was decided here: `vectors/canonical-secrets.json` is its contract.

mod context;
mod fault;
mod hash;
mod http;
mod jcs;
mod json_text;
mod mcp;
mod mcp_args;
mod number;
mod parts;
mod path;
mod raw;
mod request;
mod rules;
mod secrets;
mod sql;
mod sql_body;
mod unseen;
mod url;
mod url_ipv6;

pub use context::RequestContext;
pub use fault::Fault;
pub use hash::{RequestHash, list_hash};
pub use http::http_request;
pub use jcs::{
    Json, MAX_DEPTH, canonicalize, canonicalize_into, canonicalize_to_bytes, utf16_order,
};
pub use json_text::parse_json_text;
pub use mcp::{McpCall, mcp_request};
pub use mcp_args::{
    MAX_SAFE_NUMBER, assert_mcp_numbers, mcp_arguments_bytes, mcp_arguments_bytes_of_text,
    mcp_body_sha256, mcp_body_sha256_of_text,
};
pub use number::format_number;
pub use parts::{
    EXCLUDED_HEADERS, Sha256Hex, body_sha256, canonical_headers, headers_sha256, is_excluded_header,
};
pub use request::CanonicalRequest;
pub use rules::{KEYS, MAX_EXP, validate_json};
pub use secrets::{
    ItemVersion, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, MAX_SECRETS, SecretRole, SecretUse,
    is_field_name, is_field_value,
};
pub use sql::sql_request;
pub use sql_body::{RemovedTable, SqlParam, SqlRemoves, SqlType, sql_body_sha256};
pub use unseen::{is_space, is_unseen};
pub use url::{http_url_rule, mcp_url_rule, sql_url_rule, url_rule};
