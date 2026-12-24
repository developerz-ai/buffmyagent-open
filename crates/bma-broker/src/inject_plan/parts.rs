//! [`RequestParts`]: what the executor is about to send, in the pieces a rule may write.
//!
//! It holds no scheme, host or port: those stay in the [`BoundUrl`] the binding admitted, so a
//! rule cannot move a request to another origin. Path segments and query pairs are kept in their
//! wire form (percent-encoded), so writing one never re-encodes the others.

use std::fmt;

use http::Method;
use zeroize::Zeroizing;

use crate::url::BoundUrl;

/// One query pair, wire form.
#[derive(Clone)]
pub struct QueryPair {
    /// The name, percent-encoded as sent.
    pub name: String,
    /// The value, percent-encoded as sent; `None` for a bare `name`.
    pub value: Option<Zeroizing<String>>,
}

/// The request body and its media type.
pub struct RequestBody {
    /// The `content-type`, as the executor will send it.
    pub content_type: String,
    /// The bytes.
    pub bytes: Zeroizing<Vec<u8>>,
}

/// The parts of a request a rule may write: method, path segments, query, headers, body.
pub struct RequestParts {
    method: Method,
    segments: Vec<Zeroizing<String>>,
    query: Vec<QueryPair>,
    pub(crate) headers: Vec<(String, Zeroizing<String>)>,
    pub(crate) body: Option<RequestBody>,
}

impl RequestParts {
    /// The parts of a request to `url`, which the binding has already admitted. Header names
    /// are lowercased; nothing else is checked here (the header rules run on the result).
    #[must_use]
    pub fn new(
        method: Method,
        url: &BoundUrl,
        headers: Vec<(String, String)>,
        body: Option<RequestBody>,
    ) -> Self {
        let path = url.path().strip_prefix('/').unwrap_or(url.path());
        let segments = path
            .split('/')
            .map(|s| Zeroizing::new(s.to_owned()))
            .collect();
        let query = url
            .query()
            .filter(|query| !query.is_empty())
            .map(|query| query.split('&').map(pair).collect())
            .unwrap_or_default();
        let headers = headers
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), Zeroizing::new(value)))
            .collect();
        Self {
            method,
            segments,
            query,
            headers,
            body,
        }
    }

    /// The method.
    #[must_use]
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The path segments, wire form, without the leading `/`.
    #[must_use]
    pub fn segments(&self) -> &[Zeroizing<String>] {
        &self.segments
    }

    /// The query pairs, wire form.
    #[must_use]
    pub fn query(&self) -> &[QueryPair] {
        &self.query
    }

    /// The headers, lowercase names, in order.
    #[must_use]
    pub fn headers(&self) -> &[(String, Zeroizing<String>)] {
        &self.headers
    }

    /// The body.
    #[must_use]
    pub fn body(&self) -> Option<&RequestBody> {
        self.body.as_ref()
    }

    /// Takes the body out, for sending.
    pub fn take_body(&mut self) -> Option<RequestBody> {
        self.body.take()
    }

    /// The request target in origin form: `/path?query`. Carries what the rules wrote: never
    /// log it.
    #[must_use]
    pub fn target(&self) -> Zeroizing<String> {
        // Sized first: a buffer that grows leaves what a rule wrote behind unwiped.
        let path: usize = self.segments.iter().map(|segment| segment.len() + 1).sum();
        let pairs = self.query.iter();
        let query: usize = pairs
            .map(|pair| pair.name.len() + pair.value.as_ref().map_or(0, |value| value.len()) + 2)
            .sum();
        let mut out = Zeroizing::new(String::with_capacity(path + query));
        for segment in &self.segments {
            out.push('/');
            out.push_str(segment);
        }
        for (at, pair) in self.query.iter().enumerate() {
            out.push(if at == 0 { '?' } else { '&' });
            out.push_str(&pair.name);
            if let Some(value) = &pair.value {
                out.push('=');
                out.push_str(value);
            }
        }
        out
    }

    pub(crate) fn segments_mut(&mut self) -> &mut Vec<Zeroizing<String>> {
        &mut self.segments
    }

    pub(crate) fn query_mut(&mut self) -> &mut Vec<QueryPair> {
        &mut self.query
    }
}

/// Method, segment and pair counts, header names: no value, no path text.
impl fmt::Debug for RequestParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestParts")
            .field("method", &self.method)
            .field("segments", &self.segments.len())
            .field("query", &self.query.len())
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(n, _)| n.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("body", &self.body.as_ref().map(|b| b.bytes.len()))
            .finish()
    }
}

fn pair(text: &str) -> QueryPair {
    match text.split_once('=') {
        Some((name, value)) => QueryPair {
            name: name.to_owned(),
            value: Some(Zeroizing::new(value.to_owned())),
        },
        None => QueryPair {
            name: text.to_owned(),
            value: None,
        },
    }
}

/// `%XX` decoded, other bytes as they are; a bad escape stays literal. For comparing names and
/// finding placeholders, never for sending.
#[must_use]
pub(crate) fn percent_decode(text: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut at = 0;
    while at < text.len() {
        let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
        if text[at] == b'%'
            && let (Some(high), Some(low)) = (hex(text.get(at + 1)), hex(text.get(at + 2)))
        {
            out.push((high * 16 + low) as u8);
            at += 3;
        } else {
            out.push(text[at]);
            at += 1;
        }
    }
    out
}

/// Splits an `application/x-www-form-urlencoded` body into its pairs, wire form.
/// One at a time: a body of nothing but `&` would cost 32 times its size in a list.
pub(crate) fn form_pairs(body: &[u8]) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
    let items = body.split(|b| *b == b'&').filter(|_| !body.is_empty());
    items.map(|item| match item.iter().position(|b| *b == b'=') {
        Some(at) => (&item[..at], Some(&item[at + 1..])),
        None => (item, None),
    })
}

/// The media type without parameters, lowercase: `application/json; charset=utf-8` is
/// `application/json`.
pub(crate) fn essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}
