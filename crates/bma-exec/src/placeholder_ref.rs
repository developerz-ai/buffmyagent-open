//! Reference substitution for `fetchFor` (slice 11, step 2). The app's upstream client carries
//! the connection's secret REFERENCE where the credential goes: `<header>: <secret_ref>` or
//! `authorization: Bearer <secret_ref>` (`apps/web/app/connectors/upstream/credentialed.ts`).
//! The value is never put where the reference was: the placeholder header is removed here, and
//! the broker writes the credential from the sealed injection on every hop, after the sealed
//! binding admitted that hop's `https` URL. So the reference decides nothing about where the
//! secret goes; the sealed item does.
//!
//! - The placeholder text must equal `connection.secret.reference` exactly (bare, or after
//!   `Bearer `, the scheme case-insensitive). The reference is display metadata, so it is
//!   matched as text, never parsed into anything that is dialed.
//! - The header carrying it must be the header the sealed injection writes (`authorization`
//!   for `bearer`, `basic` and `oauth_access_token`, the named header for `header`), else
//!   `X_SECRET_BINDING_MISMATCH`.
//! - The connection's reference (or a fallback's) anywhere else, in the URL (raw or
//!   percent-encoded), the body or another header, or a header that holds a reference of another
//!   connection, is `X_SECRET_REFERENCE_INVALID`. A placeholder on a connection without a secret
//!   is too.

use bma_broker::{Injection, Refusal};
use bma_types::Code;

use crate::message::Connection;

/// Where the placeholder was: the lowercase header name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placeholder {
    /// The header that carried it.
    pub header: String,
}

fn invalid() -> Refusal {
    Code::SecretReferenceInvalid.into()
}

/// Finds the placeholder, removes its header from `headers`, and refuses a reference anywhere
/// else. `body` is the decoded request body, when it decoded.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID`.
pub fn take(
    connection: &Connection,
    headers: &mut Vec<(String, String)>,
    url: &str,
    body: &[u8],
) -> Result<Option<Placeholder>, Refusal> {
    let primary = connection.secret.as_ref().map(|s| s.reference.as_str());
    let mut known: Vec<&str> = primary.into_iter().collect();
    if let Some(spec) = &connection.secret {
        known.extend(spec.fallback.iter().map(|f| f.reference.as_str()));
    }
    known.retain(|text| !text.is_empty());
    let mut found = None;
    let mut kept = Vec::with_capacity(headers.len());
    for (name, value) in headers.drain(..) {
        let bare = strip_bearer(value.trim());
        if primary.is_some_and(|reference| bare == reference) {
            if found.is_some() {
                return Err(invalid());
            }
            found = Some(Placeholder {
                header: name.to_ascii_lowercase(),
            });
            continue;
        }
        if contains_any(value.as_bytes(), &known) || bare.parse::<bma_resolve::Reference>().is_ok()
        {
            return Err(invalid());
        }
        kept.push((name, value));
    }
    *headers = kept;
    if contains_any(url.as_bytes(), &known)
        || contains_any(&percent_decoded(url), &known)
        || contains_any(body, &known)
    {
        return Err(invalid());
    }
    Ok(found)
}

/// Step 4's check, once the sealed injection is known.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` when the placeholder is in a header the injection does not write.
pub fn check(placeholder: Option<&Placeholder>, inject: &Injection) -> Result<(), Refusal> {
    let Some(placeholder) = placeholder else {
        return Ok(());
    };
    let writes = match inject {
        Injection::Bearer | Injection::Basic { .. } | Injection::OauthAccessToken => {
            Some("authorization")
        }
        Injection::Header { name, .. } => Some(name.as_str()),
        _ => None,
    };
    if writes == Some(placeholder.header.as_str()) {
        Ok(())
    } else {
        Err(Code::SecretBindingMismatch.into())
    }
}

fn strip_bearer(value: &str) -> &str {
    match value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim_start(),
        _ => value,
    }
}

fn contains_any(haystack: &[u8], needles: &[&str]) -> bool {
    needles.iter().any(|needle| {
        let needle = needle.as_bytes();
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    })
}

/// `%XX` decoded once; anything else as is.
fn percent_decoded(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = bytes
            .get(at + 1..at + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[at], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}
