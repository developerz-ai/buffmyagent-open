//! Header rules. A caller's request headers pass a deny list before injection; an upstream's
//! response headers pass an allow list, then the redactor.

use bma_types::{Code, name_as_read};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::error::Refusal;
use crate::redact::Needles;
use crate::warning::Warning;

/// Request headers a caller never sets: credentials, framing, routing and connection control.
/// The client sets the ones it needs itself.
const DENIED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "proxy-connection",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "http2-settings",
    "accept-encoding",
];

/// True for a request header a caller never sets, in any spelling a server takes for it: the
/// deny list, or `x-forwarded-*`.
pub(crate) fn is_denied(name: &str) -> bool {
    let read = name_as_read(name);
    DENIED.contains(&read.as_str()) || read.starts_with("x-forwarded-")
}

/// Response headers that may reach the caller. The body is decoded and may be redacted, so its
/// length and encoding headers describe bytes the caller never sees and are not returned.
const ALLOWED: &[&str] = &[
    "content-type",
    "etag",
    "last-modified",
    "link",
    "retry-after",
    "location",
    "x-request-id",
    "request-id",
];

/// Response header prefixes that may reach the caller.
const ALLOWED_PREFIXES: &[&str] = &["x-ratelimit-", "ratelimit-"];

/// The caller's headers, checked. A name that is not a header name, a value with a control
/// byte, or a name given twice refuses the call with [`Code::HostUrlInvalid`] (and
/// `meta.header`). A denied name, `x-forwarded-*`, `proxy-*`, or a header the injection writes
/// (`reserved`) is dropped with a warning. Two names are one when a server may read them as one
/// ([`name_as_read`]).
pub fn filter_request(
    caller: &[(String, String)],
    reserved: &[&str],
) -> Result<(HeaderMap, Vec<Warning>), Refusal> {
    let mut kept = HeaderMap::new();
    let reserved: Vec<String> = reserved.iter().map(|name| name_as_read(name)).collect();
    let mut seen: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    for (name, value) in caller {
        let name = HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
            .map_err(|_| Refusal::from(Code::HostUrlInvalid))?;
        let lower = name.as_str();
        let read = name_as_read(lower);
        if seen.contains(&read) {
            return Err(Refusal::from(Code::HostUrlInvalid).with_meta("header", lower));
        }
        // No `proxy-*` header is in the hash an approval covers (`bma_canon::is_excluded_header`).
        let ours = is_denied(lower) || read.starts_with("proxy-") || reserved.contains(&read);
        seen.push(read);
        if ours {
            warnings.push(Warning::HeaderDropped {
                header: lower.to_owned(),
            });
            continue;
        }
        let value = HeaderValue::from_str(value)
            .map_err(|_| Refusal::from(Code::HostUrlInvalid).with_meta("header", lower))?;
        kept.insert(name, value);
    }
    Ok((kept, warnings))
}

/// The upstream's headers that may reach the caller, each value scrubbed. A value that is not
/// text is dropped. Returns the headers and the number of replacements.
#[must_use]
pub fn filter_response(headers: &HeaderMap, needles: &Needles) -> (Vec<(String, String)>, u64) {
    let mut out = Vec::new();
    let mut count = 0;
    for (name, value) in headers {
        let name = name.as_str();
        let allowed =
            ALLOWED.contains(&name) || ALLOWED_PREFIXES.iter().any(|p| name.starts_with(p));
        let Ok(value) = value.to_str() else { continue };
        if allowed {
            let (value, replaced) = needles.scrub_str(value);
            count += replaced;
            out.push((name.to_owned(), value));
        }
    }
    (out, count)
}
