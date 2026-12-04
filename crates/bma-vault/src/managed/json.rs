//! The strict JSON reading and writing every managed format shares. A reader takes exactly the
//! members it names, refuses any other, and the caller checks that the bytes are the one JCS
//! spelling of what was read, so no two texts mean one value.

use bma_canon::{Json, canonicalize, parse_json_text};
use bma_types::Code;

use crate::format::MAX_INTEGER;

/// A JSON string.
pub(crate) fn text(value: &str) -> Json {
    Json::String(value.to_owned())
}

/// A JSON integer. Every caller checks `value <= 2^53 - 1` first.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn integer(value: u64) -> Json {
    Json::Number(value as f64)
}

/// A JSON array of strings.
pub(crate) fn texts(values: &[String]) -> Json {
    Json::Array(values.iter().map(|value| text(value)).collect())
}

/// A JSON object, members as given: JCS sorts them.
pub(crate) fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

/// The JCS bytes of a tree.
pub(crate) fn canonical(json: &Json, refusal: Code) -> Result<Vec<u8>, Code> {
    canonicalize(json, "managed")
        .map(String::into_bytes)
        .map_err(|_| refusal)
}

/// Parses bytes as one JSON text: UTF-8, no duplicate key, nothing after the value.
pub(crate) fn parse(bytes: &[u8], refusal: Code) -> Result<Json, Code> {
    let text = std::str::from_utf8(bytes).map_err(|_| refusal)?;
    parse_json_text(text, "managed").map_err(|_| refusal)
}

/// The members `keys` of an object, in that order, refusing a missing one or one of another name.
pub(crate) fn members<'a>(json: &'a Json, keys: &[&str]) -> Option<Vec<&'a Json>> {
    let Json::Object(found) = json else {
        return None;
    };
    if found.len() != keys.len() {
        return None;
    }
    keys.iter()
        .map(|key| {
            found
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        })
        .collect()
}

/// A string member.
pub(crate) fn string(json: &Json) -> Option<String> {
    match json {
        Json::String(value) => Some(value.clone()),
        _ => None,
    }
}

/// An integer member from 0 to `max` (at most 2^53 - 1).
pub(crate) fn number(json: &Json, max: u64) -> Option<u64> {
    let max = max.min(MAX_INTEGER);
    match json {
        #[allow(clippy::cast_precision_loss)] // max is at most 2^53 - 1.
        Json::Number(value) if value.fract() == 0.0 && *value >= 0.0 && *value <= max as f64 => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // Checked above.
            Some(*value as u64)
        }
        _ => None,
    }
}

/// An array of strings.
pub(crate) fn strings(json: &Json) -> Option<Vec<String>> {
    match json {
        Json::Array(items) => items.iter().map(string).collect(),
        _ => None,
    }
}

/// Lowercase hex of exactly `N` bytes.
pub(crate) fn hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if text.len() != N * 2 || !text.bytes().all(digit) {
        return None;
    }
    let mut out = [0u8; N];
    for (at, slot) in out.iter_mut().enumerate() {
        let pair = text.get(at * 2..at * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// A SHA-256 written as 64 lowercase hex characters.
pub(crate) fn is_sha256_hex(text: &str) -> bool {
    hex_array::<32>(text).is_some()
}

/// Sorted by byte order and without repeats: the one spelling of a set.
pub(crate) fn is_sorted_set(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

/// Sorts and removes repeats.
pub(crate) fn sorted_set(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_arrays_are_lowercase_and_exact() {
        assert_eq!(hex_array::<2>("0aff"), Some([0x0a, 0xff]));
        for bad in ["0AFF", "0aff00", "0af", "zzzz", "+aff"] {
            assert!(hex_array::<2>(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn members_refuse_extra_and_missing_names() {
        let json = parse(br#"{"a":1,"b":2}"#, Code::SecretFormatUnsupported).unwrap();
        assert!(members(&json, &["a", "b"]).is_some());
        assert!(members(&json, &["a"]).is_none());
        assert!(members(&json, &["a", "c"]).is_none());
        assert!(parse(br#"{"a":1,"a":2}"#, Code::SecretFormatUnsupported).is_err());
    }
}
