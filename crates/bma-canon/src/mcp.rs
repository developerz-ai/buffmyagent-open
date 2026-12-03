//! A canonical request built from an MCP tool call.

use crate::context::RequestContext;
use crate::fault::Fault;
use crate::jcs::Json;
use crate::mcp_args::mcp_arguments_bytes;
use crate::parts::{Sha256Hex, headers_sha256};
use crate::request::CanonicalRequest;

/// A validated MCP call: the request, and the argument bytes the executor sends upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpCall {
    /// The canonical request, method `MCP`.
    pub request: CanonicalRequest,
    /// The canonical bytes of the arguments: exactly what was hashed, and what is sent.
    pub arguments: Vec<u8>,
}

/// The canonical request of an MCP call. `url` is `mcp+https://host[:port]/path#tool`.
///
/// # Errors
///
/// Arguments that are not an object or hold a number out of the safe range, or a field that
/// breaks a rule.
pub fn mcp_request(
    context: &RequestContext,
    url: &str,
    arguments: &Json,
) -> Result<McpCall, Fault> {
    let bytes = mcp_arguments_bytes(arguments)?;
    let request = context.request("MCP", url, headers_sha256(&[])?, Sha256Hex::of(&bytes))?;
    Ok(McpCall {
        request,
        arguments: bytes,
    })
}
