//! The encodings a hostile host echoes a value in, written from each encoder's own documentation
//! and never from the redactor's list.

#![allow(clippy::unwrap_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

/// The encodings, by the name the echo paths use.
pub const FORMS: [&str; 16] = [
    "plain",
    "base64",
    "base64-nopad",
    "base64url",
    "base64url-nopad",
    "hex",
    "HEX",
    "percent-every",
    "PERCENT-EVERY",
    "json-u",
    "json-string",
    "html",
    "html-numeric",
    "form-field",
    "encodeURIComponent",
    "encodeURI",
];

/// `bytes` in the encoding `name`.
pub fn encode(name: &str, bytes: &[u8]) -> String {
    let each = |one: fn(u8) -> String| bytes.iter().map(|b| one(*b)).collect::<String>();
    match name {
        "plain" => String::from_utf8_lossy(bytes).into_owned(),
        "base64" => STANDARD.encode(bytes),
        "base64-nopad" => STANDARD_NO_PAD.encode(bytes),
        "base64url" => URL_SAFE.encode(bytes),
        "base64url-nopad" => URL_SAFE_NO_PAD.encode(bytes),
        "hex" => hex::encode(bytes),
        "HEX" => hex::encode_upper(bytes),
        "percent-every" => each(|b| format!("%{b:02x}")),
        "PERCENT-EVERY" => each(|b| format!("%{b:02X}")),
        "json-u" => each(|b| format!("\\u{b:04x}")),
        "json-string" => serde_json::to_string(&String::from_utf8_lossy(bytes)).unwrap(),
        "html" => page(bytes, "&quot;", "&#x27;"),
        "html-numeric" => page(bytes, "&#34;", "&#39;"),
        "form-field" => each(|b| match b {
            b' ' => "+".to_owned(),
            _ => unless(b, b"*-._"),
        }),
        "encodeURIComponent" => each(|b| unless(b, b"-_.!~*'()")),
        "encodeURI" => each(|b| unless(b, b"-_.!~*'();/?:@&=+$,#")),
        other => panic!("no encoding {other}"),
    }
}

/// `byte` as it is when it is a letter, a digit or one of `kept`, else `%XX`.
fn unless(byte: u8, kept: &[u8]) -> String {
    if byte.is_ascii_alphanumeric() || kept.contains(&byte) {
        char::from(byte).to_string()
    } else {
        format!("%{byte:02X}")
    }
}

/// The text as a page writes it, the quotes as `double` and `single`.
fn page(bytes: &[u8], double: &str, single: &str) -> String {
    let text = String::from_utf8_lossy(bytes).replace('&', "&amp;");
    let text = text.replace('<', "&lt;").replace('>', "&gt;");
    text.replace('"', double).replace('\'', single)
}
