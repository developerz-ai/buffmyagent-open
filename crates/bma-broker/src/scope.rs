//! [`Scope`]: the methods and paths a connection allows. It comes from the connection row, so it
//! is cloud-supplied and can only narrow what the [`Binding`](crate::Binding) admits.

use bma_types::Code;
use http::Method;
use serde::Deserialize;

use crate::url::BoundUrl;

/// Whether a connection reads or writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// `GET`, `HEAD` and `OPTIONS` only.
    Read,
    /// Any method the scope lists.
    #[default]
    Write,
}

/// Method and path rules from the connection. Empty lists mean no narrowing.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// The methods allowed, upper case. Empty: any.
    #[serde(default, with = "methods")]
    pub methods: Vec<Method>,
    /// Path prefixes, matched segment by segment on decoded segments. Empty: any path.
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Read or write.
    #[serde(default)]
    pub mode: Mode,
}

impl Scope {
    /// Refuses a method the mode or the list does not allow ([`Code::HostMethodNotAllowed`]),
    /// then a path outside every prefix ([`Code::HostPathNotAllowed`]).
    pub fn check(&self, method: &Method, url: &BoundUrl) -> Result<(), Code> {
        let read_only = [Method::GET, Method::HEAD, Method::OPTIONS];
        if self.mode == Mode::Read && !read_only.contains(method) {
            return Err(Code::HostMethodNotAllowed);
        }
        if !self.methods.is_empty() && !self.methods.contains(method) {
            return Err(Code::HostMethodNotAllowed);
        }
        if self.path_prefixes.is_empty() {
            return Ok(());
        }
        let path = segments(url.path()).ok_or(Code::HostPathNotAllowed)?;
        let admitted = self.path_prefixes.iter().any(|prefix| {
            segments(prefix).is_some_and(|prefix| {
                let prefix = trim_trailing_empty(&prefix);
                path.len() >= prefix.len() && path[..prefix.len()] == *prefix
            })
        });
        if admitted {
            Ok(())
        } else {
            Err(Code::HostPathNotAllowed)
        }
    }
}

fn trim_trailing_empty(segments: &[Vec<u8>]) -> &[Vec<u8>] {
    let end = segments
        .iter()
        .rposition(|segment| !segment.is_empty())
        .map_or(0, |at| at + 1);
    &segments[..end]
}

/// The decoded segments of an absolute path, or `None` when a segment is `.` or `..` (raw or
/// encoded, alone or before a `;` parameter), holds an encoded `/` or `\`, or holds a broken escape.
fn segments(path: &str) -> Option<Vec<Vec<u8>>> {
    let rest = path.strip_prefix('/')?;
    rest.split('/')
        .map(|segment| {
            let lower = segment.to_ascii_lowercase();
            if lower.contains("%2f") || lower.contains("%5c") {
                return None;
            }
            let decoded = percent_decode(segment)?;
            // `..;x` is `..` to servlet containers that strip path parameters.
            let core = decoded
                .split(|byte| *byte == b';')
                .next()
                .unwrap_or_default();
            (core != b"." && core != b"..").then_some(decoded)
        })
        .collect()
}

fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let pair = bytes.get(at + 1..at + 3)?;
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    Some(out)
}

mod methods {
    use http::Method;
    use serde::{Deserialize, Deserializer};

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Method>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| crate::method::parse(text).map_err(serde::de::Error::custom))
            .collect()
    }
}
