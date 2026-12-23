//! [`BoundUrl`]: a URL parsed once. Every later step, the binding check, the dial and the request
//! line, reads this value. The input string is never used again.
//!
//! This is the only file that may call the URL parser (clippy `disallowed-methods`): a second
//! parse is where a checker and a client start to disagree.

#![allow(clippy::disallowed_methods)]

use std::fmt;
use std::net::IpAddr;

use bma_types::Code;
use url::Url;

/// The longest URL the broker accepts, in bytes: as given, and as sent, where the parser's escapes
/// count (`"` is sent as `%22`).
pub const MAX_URL_BYTES: usize = 8192;
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 253;

/// The host of a [`BoundUrl`]: a normalized DNS name or an IP literal.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Host {
    /// Lowercase A-labels, no trailing dot.
    Name(String),
    /// An IPv4 or IPv6 literal, in whatever form the parser accepted.
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// An `https` URL the broker may check and dial. Parsed once; see the module comment.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundUrl {
    url: Url,
    host: Host,
    port: u16,
}

impl BoundUrl {
    /// Parses `input`. Refusals, in order: bytes ([`Code::HostUrlInvalid`]), scheme
    /// ([`Code::HostScheme`]), credentials in the URL, the host, then the length once escaped
    /// ([`Code::HostUrlInvalid`]).
    pub fn parse(input: &str) -> Result<Self, Code> {
        refuse_bytes(input)?;
        let url = Url::parse(input).map_err(|_| Code::HostUrlInvalid)?;
        Self::from_url(url)
    }

    /// Resolves `location` (a redirect target) against this URL and parses the result with the
    /// same rules as [`BoundUrl::parse`].
    pub fn join(&self, location: &str) -> Result<Self, Code> {
        refuse_bytes(location)?;
        let url = self.url.join(location).map_err(|_| Code::HostUrlInvalid)?;
        Self::from_url(url)
    }

    fn from_url(mut url: Url) -> Result<Self, Code> {
        if url.scheme() != "https" {
            return Err(Code::HostScheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Code::HostUrlInvalid);
        }
        let host = match url.host() {
            Some(url::Host::Domain(domain)) => Host::Name(normalize_name(domain)?),
            Some(url::Host::Ipv4(ip)) => Host::Ip(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Host::Ip(IpAddr::V6(ip)),
            None => return Err(Code::HostUrlInvalid),
        };
        if let Host::Name(name) = &host
            && url.host_str() != Some(name.as_str())
        {
            url.set_host(Some(name)).map_err(|_| Code::HostUrlInvalid)?;
        }
        url.set_fragment(None);
        let port = url.port_or_known_default().ok_or(Code::HostUrlInvalid)?;
        let url = Self { url, host, port };
        // The input was measured before the parser escaped it, and a join adds the base's path:
        // measure what is sent, so an accepted URL is one that parses again.
        if url.sent_len() > MAX_URL_BYTES {
            return Err(Code::HostUrlInvalid);
        }
        Ok(url)
    }

    /// The bytes of `https://<authority><path and query>`, the parts a call is made of. Never
    /// shorter than [`BoundUrl::as_str`]: an IPv4-mapped host prints longer in the authority.
    fn sent_len(&self) -> usize {
        "https://".len() + self.authority().len() + self.path_and_query().len()
    }

    /// The normalized host.
    #[must_use]
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port, 443 when the URL names none.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path, byte for byte as the parser serialized it.
    #[must_use]
    pub fn path(&self) -> &str {
        self.url.path()
    }

    /// The query without its `?`, byte for byte as the parser serialized it.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.url.query()
    }

    /// The request target in origin form: path, then `?query` when there is one.
    #[must_use]
    pub fn path_and_query(&self) -> String {
        match self.url.query() {
            Some(query) => format!("{}?{query}", self.url.path()),
            None => self.url.path().to_owned(),
        }
    }

    /// The `Host` header value and the HTTP/2 authority: the host, with the port when it is
    /// not 443.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The whole URL, serialized. Carries the query: never log it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }

    /// The query parameter names, decoded.
    pub fn query_names(&self) -> impl Iterator<Item = String> + '_ {
        self.url.query_pairs().map(|(name, _)| name.into_owned())
    }
}

/// Prints the host and port only: a URL's path and query can carry a credential.
impl fmt::Debug for BoundUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BoundUrl({}:{})", self.host, self.port)
    }
}

/// Over-long input, ASCII control, space, backslash, or any non-ASCII byte.
fn refuse_bytes(input: &str) -> Result<(), Code> {
    let bad =
        |byte: &u8| byte.is_ascii_control() || matches!(*byte, b' ' | b'\\') || !byte.is_ascii();
    if input.len() > MAX_URL_BYTES || input.bytes().any(|byte| bad(&byte)) {
        return Err(Code::HostUrlInvalid);
    }
    Ok(())
}

/// Normalizes a DNS name: ASCII only, one trailing dot stripped, IDNA UTS 46 strict (lowercase,
/// A-labels, STD3, hyphen and length rules), no empty label, labels at most 63 bytes, names at
/// most 253. Host patterns go through the same function.
pub(crate) fn normalize_name(text: &str) -> Result<String, Code> {
    refuse_bytes(text)?;
    if text.contains('%') {
        return Err(Code::HostUrlInvalid);
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    let name = idna::domain_to_ascii_strict(text).map_err(|_| Code::HostUrlInvalid)?;
    let labels_ok = name
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= MAX_LABEL);
    if name.is_empty() || name.len() > MAX_NAME || !labels_ok {
        return Err(Code::HostUrlInvalid);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debug_form_carries_no_path_or_query() {
        let url = BoundUrl::parse("https://api.example.com/v1/x?key=hidden").unwrap();
        assert_eq!(format!("{url:?}"), "BoundUrl(api.example.com:443)");
    }

    #[test]
    fn a_name_with_a_percent_sign_is_refused() {
        assert_eq!(
            normalize_name("a%41.example.com"),
            Err(Code::HostUrlInvalid)
        );
    }
}
