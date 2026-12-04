//! The escaped spellings of a secret the redactor looks for, beside its plain encodings.
//!
//! Exactly two families, each a fixed string per value, so each is a needle like any other:
//!
//! - [`escaped_whole`]: EVERY byte escaped, as `%XX`, or as JSON `\u00XX`, or (text outside
//!   ASCII) every UTF-16 unit as `\uXXXX`. Lower and upper case hex each.
//! - [`json_minimal`]: the string a JSON serializer writes, which escapes only what it must:
//!   `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`, any other control under U+0020 as `\u00XX`, the
//!   solidus as `/` or `\/`, and text outside ASCII either left as UTF-8 or written as `\uXXXX`
//!   per UTF-16 unit. Lower and upper case hex each.
//!
//! Not covered, because the set is unbounded: a value with only SOME bytes escaped beyond what
//! these two families escape (`A` for one letter, `<` as `<`, DEL as `\u007f`), hex
//! digits of mixed case inside one value, and an encoding of an encoding. A bound host that
//! chooses such a spelling gets the value past the scan.
//!
//! Every buffer here is sized before it is written and no per-byte string is made, so the only
//! copies of the value are the returned forms, which the caller wipes.

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn digits(upper: bool) -> &'static [u8; 16] {
    if upper { UPPER } else { LOWER }
}

fn push_percent(out: &mut Vec<u8>, byte: u8, upper: bool) {
    let hex = digits(upper);
    out.extend_from_slice(&[
        b'%',
        hex[usize::from(byte >> 4)],
        hex[usize::from(byte & 15)],
    ]);
}

fn push_unit(out: &mut Vec<u8>, unit: u16, upper: bool) {
    let hex = digits(upper);
    out.extend_from_slice(b"\\u");
    for shift in [12u16, 8, 4, 0] {
        out.push(hex[usize::from((unit >> shift) & 15)]);
    }
}

/// The UTF-16 units of `text` as `\uXXXX` each.
fn units_escaped(text: &str, upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 6);
    let mut pair = [0u16; 2];
    for one in text.chars() {
        for unit in one.encode_utf16(&mut pair) {
            push_unit(&mut out, *unit, upper);
        }
    }
    out
}

/// The forms with every byte escaped; see the module header.
pub(crate) fn escaped_whole(value: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = Vec::with_capacity(6);
    for upper in [false, true] {
        let mut percent = Vec::with_capacity(value.len() * 3);
        let mut json = Vec::with_capacity(value.len() * 6);
        for byte in value {
            push_percent(&mut percent, *byte, upper);
            push_unit(&mut json, u16::from(*byte), upper);
        }
        forms.extend([percent, json]);
        if let Some(text) = non_ascii(value) {
            forms.push(units_escaped(text, upper));
        }
    }
    forms
}

fn non_ascii(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value)
        .ok()
        .filter(|text| !text.is_ascii())
}

/// The forms a JSON serializer writes; see the module header. A value that is not UTF-8 cannot
/// be a JSON string and has none. A value with nothing to escape yields itself, which the caller
/// drops as a duplicate.
pub(crate) fn json_minimal(value: &[u8]) -> Vec<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(value) else {
        return Vec::new();
    };
    let mut forms = Vec::with_capacity(8);
    for solidus in [false, true] {
        for upper in [false, true] {
            forms.push(json_string(text, solidus, upper, false));
            if !text.is_ascii() {
                forms.push(json_string(text, solidus, upper, true));
            }
        }
    }
    forms
}

fn json_string(text: &str, solidus: bool, upper: bool, ascii_only: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 6);
    let mut utf8 = [0u8; 4];
    let mut pair = [0u16; 2];
    for one in text.chars() {
        match one {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '/' if solidus => out.extend_from_slice(b"\\/"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            control if u32::from(control) < 0x20 => push_unit(&mut out, control as u16, upper),
            other if ascii_only && !other.is_ascii() => {
                for unit in other.encode_utf16(&mut pair) {
                    push_unit(&mut out, *unit, upper);
                }
            }
            other => out.extend_from_slice(other.encode_utf8(&mut utf8).as_bytes()),
        }
    }
    out
}
