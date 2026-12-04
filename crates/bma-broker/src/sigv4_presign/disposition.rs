//! `response-content-disposition: attachment`, so a link downloads instead of rendering.

use super::limits::invalid;
use crate::Refusal;
use crate::sigv4::encode;

const MAX_NAME_BYTES: usize = 255;

/// A file name: not empty, at most 255 bytes, no control character, quote or backslash.
pub(super) fn check(name: &str) -> Result<(), Refusal> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(invalid("download name"));
    }
    Ok(())
}

/// The header value for a checked name. Non-ASCII names add the RFC 5987 `filename*` form, with
/// an ASCII fallback for old clients.
pub(super) fn value(name: &str) -> String {
    if name.is_ascii() {
        return format!("attachment; filename=\"{name}\"");
    }
    let fallback: String = name
        .chars()
        .map(|c| if c.is_ascii() { c } else { '_' })
        .collect();
    format!(
        "attachment; filename=\"{fallback}\"; filename*=UTF-8''{}",
        encode(name.as_bytes())
    )
}
