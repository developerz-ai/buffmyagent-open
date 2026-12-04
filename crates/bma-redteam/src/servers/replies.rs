//! The answers a hostile or honest peer writes, as raw bytes.

use std::io::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::write::GzEncoder;

fn head(status: u16, headers: &[(&str, &str)], framing: &str) -> String {
    let mut head = format!("HTTP/1.1 {status} X\r\n{framing}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head + "\r\n"
}

/// A whole response with a content length, in one write. The connection stays open.
#[must_use]
pub fn reply(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<Vec<u8>> {
    let head = head(status, headers, &format!("content-length: {}", body.len()));
    vec![[head.as_bytes(), body].concat()]
}

/// A chunked response, one write per chunk: a value split across `chunks` arrives in pieces.
#[must_use]
pub fn chunked(status: u16, headers: &[(&str, &str)], chunks: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = vec![head(status, headers, "transfer-encoding: chunked").into_bytes()];
    for chunk in chunks.iter().filter(|chunk| !chunk.is_empty()) {
        out.push([format!("{:x}\r\n", chunk.len()).as_bytes(), chunk, b"\r\n"].concat());
    }
    out.push(b"0\r\n\r\n".to_vec());
    out
}

/// A redirect to `location` with `status` (301, 302, 303, 307, 308).
#[must_use]
pub fn redirect(status: u16, location: &str) -> Vec<Vec<u8>> {
    reply(status, &[("location", location)], b"")
}

/// `body`, gzip-compressed for real (not stored), so the value is not in the bytes on the wire.
#[must_use]
pub fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(body).expect("gzip into memory");
    encoder.finish().expect("gzip into memory")
}

/// A `content-encoding: gzip` response.
#[must_use]
pub fn gzipped(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<Vec<u8>> {
    let mut all = vec![("content-encoding", "gzip")];
    all.extend_from_slice(headers);
    reply(status, &all, &gzip(body))
}

/// The ways an API reflects a credential it was sent, each named: raw, base64 (standard and
/// URL), hex, percent-encoded, inside a basic-auth pair, and as a JSON string.
#[must_use]
pub fn reflections(value: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let percent: String = value.iter().map(|b| format!("%{b:02X}")).collect();
    vec![
        ("raw", value.to_vec()),
        ("base64", STANDARD.encode(value).into_bytes()),
        ("base64url", URL_SAFE_NO_PAD.encode(value).into_bytes()),
        ("hex", hex::encode(value).into_bytes()),
        ("percent", percent.into_bytes()),
        (
            "basic",
            STANDARD.encode([b"user:", value].concat()).into_bytes(),
        ),
        (
            "json",
            serde_json::to_vec(&String::from_utf8_lossy(value)).unwrap_or_default(),
        ),
    ]
}
