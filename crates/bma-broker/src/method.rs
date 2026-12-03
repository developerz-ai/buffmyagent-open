//! The methods the broker sends. No `CONNECT`, no `TRACE`, no extension method.

use bma_types::Code;
use http::Method;

/// The methods a request may carry.
pub const ALLOWED: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

/// Parses an upper-case method name. Anything outside [`ALLOWED`] is
/// [`Code::HostMethodNotAllowed`].
pub fn parse(text: &str) -> Result<Method, Code> {
    ALLOWED
        .iter()
        .find(|method| method.as_str() == text)
        .cloned()
        .ok_or(Code::HostMethodNotAllowed)
}
