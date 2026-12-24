//! The field rules of a canonical request, one per key, over the parsed JSON value. A verifier
//! reads a request as JSON, so the rules judge JSON values, in the reference's order.

use crate::fault::{Fault, refuse};
use crate::jcs::Json;
use crate::raw::js_key_order;
use crate::secrets::{SECRETS, secrets_rule};
use crate::url::url_rule;

/// The twelve keys that are always present, in the order the rules run. `secrets` is the one key
/// a request may have beside them.
pub const KEYS: [&str; 12] = [
    "v",
    "org",
    "project",
    "connection",
    "method",
    "url",
    "headers_sha256",
    "body_sha256",
    "actor",
    "run",
    "nonce",
    "exp",
];

/// The largest `exp`: past it, a double no longer holds every integer.
pub const MAX_EXP: u64 = 9_007_199_254_740_991;

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// A lowercase hyphenated UUID, `8-4-4-4-12`.
pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => lower_hex(byte),
        })
}

/// `builtin:[a-z][a-z0-9_-]{0,62}`
fn is_builtin(text: &str) -> bool {
    text.strip_prefix("builtin:").is_some_and(|name| {
        name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && name.len() <= 63
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            })
    })
}

fn is_actor(text: &str) -> bool {
    let id = text
        .strip_prefix("user:")
        .or_else(|| text.strip_prefix("agent:"));
    id.is_some_and(is_uuid)
}

fn is_method(text: &str) -> bool {
    (1..=16).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(lower_hex)
}

/// 16 bytes are 21 full base64url characters and one that carries 2 bits: one of four.
fn is_nonce(text: &str) -> bool {
    let base64url = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-';
    text.len() == 22 && text.bytes().take(21).all(base64url) && text.ends_with(['A', 'Q', 'g', 'w'])
}

/// An integer from 1 to [`MAX_EXP`].
pub(crate) fn is_exp(value: &Json) -> bool {
    // `MAX_EXP` is 2^53 − 1, exactly representable, so the comparison is exact.
    const MAX: f64 = 9_007_199_254_740_991.0;
    matches!(value, Json::Number(number) if number.fract() == 0.0 && *number > 0.0 && *number <= MAX)
}

fn text_rule(value: &Json, holds: fn(&str) -> bool) -> bool {
    matches!(value, Json::String(text) if holds(text))
}

/// The phrase the value of `key` breaks, or `None`. The URL needs the method, so it is apart.
fn field_rule(key: &str, value: &Json) -> Option<&'static str> {
    let (holds, phrase) = match key {
        "v" => (
            matches!(value, Json::Number(number) if *number == 1.0),
            "version is not 1",
        ),
        "org" | "project" => (text_rule(value, is_uuid), "not a lowercase UUID"),
        "connection" => (
            text_rule(value, |text| is_uuid(text) || is_builtin(text)),
            "not a lowercase UUID or builtin:<name>",
        ),
        "method" => (text_rule(value, is_method), "not 1 to 16 uppercase letters"),
        "headers_sha256" | "body_sha256" => {
            (text_rule(value, is_sha256_hex), "not 64 lowercase hex")
        }
        "actor" => (
            text_rule(value, is_actor),
            "not user:<uuid> or agent:<uuid>",
        ),
        "run" => (
            *value == Json::Null || text_rule(value, is_uuid),
            "not a lowercase UUID or null",
        ),
        "nonce" => (text_rule(value, is_nonce), "not 22 characters of base64url"),
        "exp" => (is_exp(value), "not an integer of Unix seconds above 0"),
        _ => (true, ""),
    };
    (!holds).then_some(phrase)
}

/// Checks a parsed request against every field rule. Refuses naming the first field that breaks
/// one: an unknown key first, then each key in [`KEYS`] order, then `secrets`, the URL last.
/// Nothing is repaired.
///
/// # Errors
///
/// The first broken rule.
pub fn validate_json(input: &Json) -> Result<(), Fault> {
    let Json::Object(members) = input else {
        return refuse("request", "not an object");
    };
    let ordered = js_key_order(members);
    if let Some((key, _)) = ordered
        .iter()
        .find(|(key, _)| key != SECRETS && !KEYS.contains(&key.as_str()))
    {
        return refuse(key.as_str(), "unknown key");
    }
    let get = |key: &str| {
        ordered
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    for key in KEYS {
        let Some(value) = get(key) else {
            return refuse(key, "missing key");
        };
        if key == "url" {
            continue;
        }
        if let Some(phrase) = field_rule(key, value) {
            return refuse(key, phrase);
        }
    }
    if let Some(phrase) = get(SECRETS).and_then(secrets_rule) {
        return refuse(SECRETS, phrase);
    }
    let (Some(Json::String(url)), Some(Json::String(method))) = (get("url"), get("method")) else {
        return refuse("url", "not a string");
    };
    match url_rule(method, url) {
        Some(phrase) => refuse("url", phrase),
        None => Ok(()),
    }
}
