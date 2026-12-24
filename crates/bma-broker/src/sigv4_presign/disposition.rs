//! `response-content-disposition: attachment`, so a link downloads instead of rendering.

use super::PresignSpec;
use super::limits::invalid;
use crate::Refusal;
use crate::sigv4::encode;

/// The query parameter a store answers the header from.
pub(super) const PARAMETER: &str = "response-content-disposition";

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

/// What a link allows beside its object, as the canonical request's query names it: the lifetime,
/// the size of an upload (a signed header, which the header digest leaves out with every other
/// `content-length`) and the name a download is saved under. So a person approves all three.
#[must_use]
pub fn asked_query(spec: &PresignSpec<'_>) -> String {
    let mut query = format!("X-Amz-Expires={}", spec.seconds);
    if let Some(upload) = &spec.upload {
        query.push_str(&format!("&content-length={}", upload.content_length));
    }
    if let Some(name) = spec.download_name {
        query.push_str(&format!("&{PARAMETER}={}", encode(value(name).as_bytes())));
    }
    query
}
