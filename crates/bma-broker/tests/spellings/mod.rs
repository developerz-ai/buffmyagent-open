//! The escaped spellings a host may echo a secret in, written here from the serializers'
//! documented behaviour and never taken from `escape_forms.rs`: a test that compared the
//! redactor with its own list would prove nothing.

#![allow(dead_code, clippy::unwrap_used)]

/// What Go's `encoding/json` and Rails' `to_json` escape beyond what JSON requires.
pub const GO: &[char] = &['<', '>', '&', '\u{2028}', '\u{2029}'];
/// What Gson escapes beyond what JSON requires.
pub const GSON: &[char] = &['<', '>', '&', '=', '\'', '\u{2028}', '\u{2029}'];
/// A serializer that only keeps its output safe to paste into a script.
pub const LINE_SEPARATORS: &[char] = &['\u{2028}', '\u{2029}'];

/// The inside of the JSON string a serializer writes for `value` when it also writes each
/// character of `set` as `\uXXXX`, in lower or upper case hex.
pub fn html_safe(value: &str, set: &[char], upper: bool) -> String {
    let mut out = String::new();
    for one in value.chars() {
        if set.contains(&one) {
            let unit = one as u32;
            out.push_str(&if upper {
                format!("\\u{unit:04X}")
            } else {
                format!("\\u{unit:04x}")
            });
        } else {
            let quoted = serde_json::to_string(&one.to_string()).unwrap();
            out.push_str(&quoted[1..quoted.len() - 1]);
        }
    }
    out
}

/// Every byte of `value` through `escape`.
pub fn every_byte(value: &[u8], escape: fn(u8) -> String) -> Vec<u8> {
    let text: String = value.iter().map(|byte| escape(*byte)).collect();
    text.into_bytes()
}

/// Every escaped spelling of `value`: each byte as `%XX` or `\u00XX`, and, for text, what a
/// JSON serializer writes plainly and with each HTML-safe set, in both hex cases.
pub fn escaped(value: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = vec![
        every_byte(value, |byte| format!("%{byte:02x}")),
        every_byte(value, |byte| format!("%{byte:02X}")),
        every_byte(value, |byte| format!("\\u{byte:04x}")),
        every_byte(value, |byte| format!("\\u{byte:04X}")),
    ];
    if let Ok(text) = std::str::from_utf8(value) {
        for set in [&[][..], LINE_SEPARATORS, GO, GSON] {
            for upper in [false, true] {
                forms.push(html_safe(text, set, upper).into_bytes());
            }
        }
    }
    forms.sort();
    forms.dedup();
    forms
}

/// Every form the redactor is documented to find: the plain encodings (raw, base64 and
/// base64url with and without padding, hex in both cases, percent-encoded where reserved) and
/// [`escaped`].
pub fn all(value: &[u8]) -> Vec<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let reserved = |upper: bool| -> Vec<u8> {
        let escape = |byte: u8| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ if upper => format!("%{byte:02X}"),
            _ => format!("%{byte:02x}"),
        };
        value
            .iter()
            .map(|byte| escape(*byte))
            .collect::<String>()
            .into_bytes()
    };
    let mut forms = vec![
        value.to_vec(),
        STANDARD.encode(value).into_bytes(),
        STANDARD_NO_PAD.encode(value).into_bytes(),
        URL_SAFE.encode(value).into_bytes(),
        URL_SAFE_NO_PAD.encode(value).into_bytes(),
        hex::encode(value).into_bytes(),
        hex::encode_upper(value).into_bytes(),
        reserved(false),
        reserved(true),
    ];
    forms.extend(escaped(value));
    forms.sort();
    forms.dedup();
    forms
}
