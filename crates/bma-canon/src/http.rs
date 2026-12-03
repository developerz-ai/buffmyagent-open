//! A canonical request built from a prepared HTTP request: after injection is planned and before
//! it is applied, so an injected credential never enters the hash.

use crate::context::RequestContext;
use crate::fault::{Fault, refuse};
use crate::parts::{body_sha256, headers_sha256};
use crate::request::CanonicalRequest;

/// The canonical request of an HTTP call.
///
/// `url` is the already normalized URL: it is checked and refused, never repaired. `headers`
/// are the pairs the caller set, in the order they are sent; excluded names (`authorization`,
/// `cookie`, every `proxy-*` and the transport's own) are dropped here, and the caller leaves out
/// a credential it injects under any other name. `body` is the exact bytes sent.
///
/// # Errors
///
/// `SQL` or `MCP` as the method (they have their own builders), a header name that is not a
/// token, or a field that breaks a rule.
pub fn http_request(
    context: &RequestContext,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<CanonicalRequest, Fault> {
    if method == "SQL" || method == "MCP" {
        return refuse("method", "SQL and MCP have their own builders");
    }
    context.request(method, url, headers_sha256(headers)?, body_sha256(body))
}
