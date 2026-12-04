//! A URL fill: a path segment or a query value replaced by an encoded value, then the URL parsed
//! again. The host and the port must come out as they went in, else `X_HOST_URL_INVALID`: a
//! fill never moves a call to another host.

use bma_broker::{BoundUrl, Refusal};
use bma_types::Code;

use crate::pointer::Target;

/// Percent-encodes everything but the unreserved characters (RFC 3986).
#[must_use]
pub fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `url` with `target` set to `value`, parsed again and checked.
///
/// # Errors
///
/// `X_HOST_URL_INVALID`: no such segment, a URL that does not parse, or another host or port.
pub fn filled(url: &BoundUrl, target: &Target, value: &str) -> Result<String, Refusal> {
    let invalid = || Refusal::from(Code::HostUrlInvalid).with_cause("fill");
    let encoded = encode(value);
    let mut path = url.path().to_owned();
    let mut query = url.query().map(str::to_owned);
    match target {
        Target::PathSegment(n) => {
            let mut segments: Vec<&str> =
                path.strip_prefix('/').unwrap_or(&path).split('/').collect();
            let segment = segments.get_mut(*n).ok_or_else(invalid)?;
            *segment = &encoded;
            path = format!("/{}", segments.join("/"));
        }
        Target::Query(name) => {
            let key = encode(name);
            let mut pairs: Vec<String> = query
                .as_deref()
                .filter(|text| !text.is_empty())
                .map(|text| text.split('&').map(str::to_owned).collect())
                .unwrap_or_default();
            let mut found = false;
            for pair in &mut pairs {
                let pair_name = pair.split('=').next().unwrap_or_default();
                if pair_name == key || pair_name == name {
                    *pair = format!("{key}={encoded}");
                    found = true;
                }
            }
            if !found {
                pairs.push(format!("{key}={encoded}"));
            }
            query = Some(pairs.join("&"));
        }
        Target::Header(_) | Target::Body(_) | Target::SqlParam(_) => return Err(invalid()),
    }
    let text = match &query {
        Some(query) => format!("https://{}{path}?{query}", url.authority()),
        None => format!("https://{}{path}", url.authority()),
    };
    let after = BoundUrl::parse(&text).map_err(|_| invalid())?;
    // The parser must keep what was built: a value it would normalize (`..`, `.`) is refused.
    let kept = after.path() == path && after.query() == query.as_deref();
    if after.host() != url.host() || after.port() != url.port() || !kept {
        return Err(invalid());
    }
    Ok(after.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> BoundUrl {
        BoundUrl::parse(text).unwrap()
    }

    #[test]
    fn a_segment_value_cannot_move_the_host() {
        let base = url("https://api.example.com/v1/users/me?x=1");
        for hostile in [
            "@evil.example.com",
            "//evil.example.com",
            "../../x",
            "a/b",
            "%2F",
        ] {
            let out = filled(&base, &Target::PathSegment(2), hostile).unwrap();
            let parsed = url(&out);
            assert_eq!(parsed.host(), base.host(), "{hostile}");
            assert_eq!(parsed.query(), Some("x=1"));
        }
        for traversal in ["..", "."] {
            assert!(
                filled(&base, &Target::PathSegment(2), traversal).is_err(),
                "{traversal}"
            );
        }
        let out = filled(&base, &Target::PathSegment(2), "42").unwrap();
        assert_eq!(out, "https://api.example.com/v1/users/42?x=1");
        assert!(filled(&base, &Target::PathSegment(9), "x").is_err());
    }

    #[test]
    fn a_query_value_is_set_or_added() {
        let base = url("https://api.example.com/v1?page=1&q=a");
        let out = filled(&base, &Target::Query("page".into()), "2&admin=1").unwrap();
        assert_eq!(out, "https://api.example.com/v1?page=2%26admin%3D1&q=a");
        let out = filled(&base, &Target::Query("cursor".into()), "z").unwrap();
        assert_eq!(out, "https://api.example.com/v1?page=1&q=a&cursor=z");
    }
}
