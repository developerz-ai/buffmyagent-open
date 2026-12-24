//! AWS Signature Version 4 header signing, the `aws_sigv4 { region, service }` injection.
//!
//! The broker calls [`sign`] after the host-binding check, on the request exactly as it will be
//! sent, and adds the headers it returns. The derived signing key and every intermediate HMAC are
//! zeroized on drop. A refusal is [`Code::SecretFormatUnsupported`] and never echoes the input.

use std::time::{SystemTime, UNIX_EPOCH};

use bma_types::Code;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The largest body whose SHA-256 goes into the signature. Above it the payload is unsigned.
pub const MAX_SIGNED_PAYLOAD: usize = 16 * 1024 * 1024;

pub(crate) const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub(crate) const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
/// Header names this module writes. A caller header with one of these names is refused.
const RESERVED: [&str; 5] = ["host", "authorization", "x-amz-date", X_SHA, X_TOKEN];
const X_SHA: &str = "x-amz-content-sha256";
const X_TOKEN: &str = "x-amz-security-token";

/// The body as it goes into the signature.
#[derive(Clone, Copy, Debug)]
pub enum Payload<'a> {
    /// The body is hashed.
    Bytes(&'a [u8]),
    /// The body is not hashed: `UNSIGNED-PAYLOAD`.
    Unsigned,
}

impl<'a> Payload<'a> {
    /// Hashes the body up to [`MAX_SIGNED_PAYLOAD`] bytes, leaves it unsigned above.
    #[must_use]
    pub fn for_body(body: &'a [u8]) -> Self {
        if body.len() > MAX_SIGNED_PAYLOAD {
            Payload::Unsigned
        } else {
            Payload::Bytes(body)
        }
    }
}

/// The credential. Deliberately not `Debug`: it holds the secret.
pub struct Keys<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a [u8],
    pub session_token: Option<&'a str>,
}

/// The request to sign, as it goes on the wire.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The `Host` header value as sent, e.g. `example.amazonaws.com` or `host:8443`.
    pub authority: &'a str,
    /// The path exactly as it goes on the wire, already percent-encoded.
    pub path: &'a str,
    /// The raw query without `?`, as on the wire.
    pub query: Option<&'a str>,
    /// Every other header that will be sent, lowercase names. All of them are signed.
    pub headers: &'a [(String, String)],
    pub payload: Payload<'a>,
    pub region: &'a str,
    pub service: &'a str,
    pub time: SystemTime,
}

/// The intermediate texts of one signature, for the vector tests. Holds no secret key.
#[doc(hidden)]
pub struct Signed {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub headers: Vec<(String, String)>,
}

/// Signs `request`. Returns the headers to ADD, lowercase names: `x-amz-date`,
/// `x-amz-content-sha256`, `x-amz-security-token` with a session token, then `authorization`.
pub fn sign(request: &Request<'_>, keys: &Keys<'_>) -> Result<Vec<(String, String)>, Code> {
    sign_parts(request, keys, true).map(|signed| signed.headers)
}

/// [`sign`] with `x-amz-content-sha256` optional, as the AWS test suite signs. Not API.
#[doc(hidden)]
pub fn sign_parts(
    request: &Request<'_>,
    keys: &Keys<'_>,
    content_header: bool,
) -> Result<Signed, Code> {
    let printable = |text: &[u8]| !text.is_empty() && text.iter().all(|b| b.is_ascii_graphic());
    let scope_part = |text: &str| printable(text.as_bytes()) && !text.contains('/');
    if !printable(keys.access_key_id.as_bytes())
        || !printable(keys.secret_access_key)
        || !keys.session_token.is_none_or(|t| printable(t.as_bytes()))
        || !scope_part(request.region)
        || !scope_part(request.service)
        || request
            .headers
            .iter()
            .any(|(n, _)| RESERVED.iter().any(|r| n.eq_ignore_ascii_case(r)))
    {
        return Err(Code::SecretFormatUnsupported);
    }
    let since_epoch = request.time.duration_since(UNIX_EPOCH);
    let (stamp, day) = timestamp(
        since_epoch
            .map_err(|_| Code::SecretFormatUnsupported)?
            .as_secs(),
    );
    let payload_hash = match request.payload {
        Payload::Bytes(body) => hex::encode(Sha256::digest(body)),
        Payload::Unsigned => UNSIGNED.to_owned(),
    };
    let mut added = vec![("x-amz-date".to_owned(), stamp.clone())];
    if content_header {
        added.push((X_SHA.to_owned(), payload_hash.clone()));
    }
    if let Some(token) = keys.session_token {
        added.push((X_TOKEN.to_owned(), token.to_owned()));
    }
    let mut signed: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), trim_value(value)))
        .chain([("host".to_owned(), trim_value(request.authority))])
        .chain(added.iter().cloned())
        .collect();
    signed.sort_by(|a, b| a.0.cmp(&b.0));
    let (header_block, signed_names) = header_lines(&signed);
    let uri = canonical_uri(request.path, request.service == "s3");
    let query = canonical_query(request.query.unwrap_or(""));
    let canonical_request = format!(
        "{}\n{uri}\n{query}\n{header_block}\n{signed_names}\n{payload_hash}",
        request.method
    );
    let scope = format!("{day}/{}/{}/aws4_request", request.region, request.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{stamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let mut secret = Zeroizing::new(Vec::with_capacity(keys.secret_access_key.len() + 4));
    secret.extend_from_slice(b"AWS4");
    secret.extend_from_slice(keys.secret_access_key);
    let k_date = hmac(&secret, day.as_bytes())?;
    let k_region = hmac(k_date.as_slice(), request.region.as_bytes())?;
    let k_service = hmac(k_region.as_slice(), request.service.as_bytes())?;
    let k_signing = hmac(k_service.as_slice(), b"aws4_request")?;
    let signature = hmac(k_signing.as_slice(), string_to_sign.as_bytes())?;

    added.push((
        "authorization".to_owned(),
        format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_names}, Signature={}",
            keys.access_key_id,
            hex::encode(signature.as_slice()),
        ),
    ));
    Ok(Signed {
        canonical_request,
        string_to_sign,
        headers: added,
    })
}

pub(crate) fn hmac(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 32]>, Code> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| Code::SecretFormatUnsupported)?;
    mac.update(data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// `YYYYMMDDTHHMMSSZ` and `YYYYMMDD` from Unix seconds, in UTC.
pub(crate) fn timestamp(seconds: u64) -> (String, String) {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    // Howard Hinnant's civil_from_days, for days since 1970-01-01 (never negative here).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let day = format!("{y:04}{m:02}{d:02}");
    let (h, min, s) = (rest / 3600, rest % 3600 / 60, rest % 60);
    (format!("{day}T{h:02}{min:02}{s:02}Z"), day)
}

/// Trims a header value and collapses each run of spaces to one.
fn trim_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The canonical header block and the signed header list. `headers` is sorted by name; repeated
/// names are joined with commas in the order they were given.
fn header_lines(headers: &[(String, String)]) -> (String, String) {
    let mut block = String::new();
    let mut names: Vec<&str> = Vec::new();
    for (name, value) in headers {
        if names.last() == Some(&name.as_str()) {
            block.pop();
            block.push(',');
        } else {
            names.push(name);
            block.push_str(name);
            block.push(':');
        }
        block.push_str(value);
        block.push('\n');
    }
    (block, names.join(";"))
}

/// The canonical URI. S3 signs the wire path as is. Every other service removes dot segments and
/// empty segments, then encodes each segment again: the wire form is encoded once already.
fn canonical_uri(path: &str, s3: bool) -> String {
    if s3 && !path.is_empty() {
        return path.to_owned();
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let encoded: Vec<String> = segments.iter().map(|s| encode(s.as_bytes())).collect();
    let mut out = format!("/{}", encoded.join("/"));
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    if trailing && !segments.is_empty() {
        out.push('/');
    }
    out
}

/// The canonical query: each name and value decoded from the wire, encoded with AWS rules, the
/// pairs sorted by encoded name then encoded value.
fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (encode(&decode(name)), encode(&decode(value)))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes every byte outside `A-Z a-z 0-9 - _ . ~`, with uppercase hex.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decodes `%XX`. A `%` not followed by two hex digits stays a literal `%`.
fn decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex_pair = bytes
            .get(i + 1..i + 3)
            .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            .and_then(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok());
        match (bytes[i], hex_pair) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}
