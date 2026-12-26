//! A canonical request built from the exact statement and its bound parameters.

use crate::context::RequestContext;
use crate::fault::Fault;
use crate::parts::headers_sha256;
use crate::request::CanonicalRequest;
use crate::sql_body::{SqlParam, SqlRemoves, sql_body_sha256};

/// The canonical request of a SQL call. `url` is `postgres://host:port/database` or
/// `mysql://host:port/database`: lowercase host, explicit port, no user. The method is `SQL` and
/// `headers_sha256` is the hash of `[]`.
///
/// # Errors
///
/// An empty statement, a parameter not in its one spelling, or a field that breaks a rule.
pub fn sql_request(
    context: &RequestContext,
    url: &str,
    sql: &str,
    params: &[SqlParam],
    removes: Option<&SqlRemoves>,
) -> Result<CanonicalRequest, Fault> {
    context.request(
        "SQL",
        url,
        headers_sha256(&[])?,
        sql_body_sha256(sql, params, removes)?,
    )
}
