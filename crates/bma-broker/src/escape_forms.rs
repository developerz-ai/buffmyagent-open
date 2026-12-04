//! The escaped spellings of a secret the redactor looks for, beside its plain encodings.
//!
//! Two families, each a fixed string per value, so each is a needle like any other:
//!
//! - [`escaped_whole`]: EVERY byte escaped, as `%XX`, or as JSON `\u00XX`, or (text outside
//!   ASCII) every UTF-16 unit as `\uXXXX`. Lower and upper case hex each.
//! - [`json_strings`]: the string a JSON serializer writes. All of them write `\"`, `\\`, `\n`,
//!   `\r`, `\t`, `\b`, `\f`, any other control under U+0020 as `\u00XX`, the solidus as `/` or
//!   `\/`, and text outside ASCII either as UTF-8 or as `\uXXXX` per UTF-16 unit. Beyond that
//!   a serializer that keeps its output safe to paste into HTML or a script also writes some
//!   characters as `\uXXXX`, one fixed set each ([`HtmlSafe`]):
//!
//!   | Set | Written as `\uXXXX` | Default of |
//!   |---|---|---|
//!   | none | nothing more | most serializers |
//!   | line separators | U+2028, U+2029 | Rails `to_json` |
//!   | Go | `<`, `>`, `&`, U+2028, U+2029 | Go `encoding/json`, Rails with HTML entities escaped |
//!   | Gson | `<`, `>`, `&`, `=`, `'`, U+2028, U+2029 | Gson |
//!
//!   Lower and upper case hex each.
//!
//! Not covered: a set of characters no row above names (.NET's default encoder also writes `"`,
//! `+` and a backtick as `\uXXXX`), one letter escaped on its own (`\u0041` for `A`), DEL as
//! `\u007f`, hex digits of mixed case inside one value, and an encoding of an encoding. A bound
//! host that chooses such a spelling gets the value past the scan.
//!
//! Every buffer here is sized before it is written, wipes itself when dropped and no per-byte
//! string is made, so the only copies of the value are the returned forms.

use zeroize::Zeroizing;

/// One form of a secret. Wiped when dropped.
pub(crate) type Form = Zeroizing<Vec<u8>>;

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn digits(upper: bool) -> &'static [u8; 16] {
    if upper { UPPER } else { LOWER }
}

/// `%XX` of `byte`, written digit by digit: no string of the byte is made.
pub(crate) fn push_percent(out: &mut Vec<u8>, byte: u8, upper: bool) {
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

fn push_units(out: &mut Vec<u8>, one: char, upper: bool) {
    let mut pair = [0u16; 2];
    for unit in one.encode_utf16(&mut pair) {
        push_unit(out, *unit, upper);
    }
}

/// The UTF-16 units of `text` as `\uXXXX` each.
fn units_escaped(text: &str, upper: bool) -> Form {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 6));
    for one in text.chars() {
        push_units(&mut out, one, upper);
    }
    out
}

/// The forms with every byte escaped; see the module header.
pub(crate) fn escaped_whole(value: &[u8]) -> Vec<Form> {
    let mut forms = Vec::with_capacity(6);
    for upper in [false, true] {
        let mut percent = Zeroizing::new(Vec::with_capacity(value.len() * 3));
        let mut json = Zeroizing::new(Vec::with_capacity(value.len() * 6));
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

/// What a serializer writes as `\uXXXX` beyond what JSON requires; the table is in the module
/// header.
#[derive(Clone, Copy)]
enum HtmlSafe {
    No,
    LineSeparators,
    Go,
    Gson,
}

impl HtmlSafe {
    const ALL: [Self; 4] = [Self::No, Self::LineSeparators, Self::Go, Self::Gson];

    fn escapes(self, one: char) -> bool {
        let separator = matches!(one, '\u{2028}' | '\u{2029}');
        let markup = matches!(one, '<' | '>' | '&');
        match self {
            Self::No => false,
            Self::LineSeparators => separator,
            Self::Go => separator || markup,
            Self::Gson => separator || markup || matches!(one, '=' | '\''),
        }
    }
}

/// How one serializer writes a string.
#[derive(Clone, Copy)]
struct Spelling {
    html: HtmlSafe,
    solidus: bool,
    upper: bool,
    ascii_only: bool,
}

/// The forms a JSON serializer writes; see the module header. A value that is not UTF-8 cannot
/// be a JSON string and has none. Spellings that come out alike (a value with nothing to
/// escape yields itself each time) are dropped by the caller as duplicates.
pub(crate) fn json_strings(value: &[u8]) -> Vec<Form> {
    let Ok(text) = std::str::from_utf8(value) else {
        return Vec::new();
    };
    let widths: &[bool] = if text.is_ascii() {
        &[false]
    } else {
        &[false, true]
    };
    let mut forms = Vec::with_capacity(HtmlSafe::ALL.len() * 4 * widths.len());
    for html in HtmlSafe::ALL {
        for solidus in [false, true] {
            for upper in [false, true] {
                for ascii_only in widths {
                    forms.push(json_string(
                        text,
                        Spelling {
                            html,
                            solidus,
                            upper,
                            ascii_only: *ascii_only,
                        },
                    ));
                }
            }
        }
    }
    forms
}

fn json_string(text: &str, how: Spelling) -> Form {
    // Six bytes per UTF-16 unit at most, and a character has at least one byte per unit.
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 6));
    let mut utf8 = [0u8; 4];
    for one in text.chars() {
        match one {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '/' if how.solidus => out.extend_from_slice(b"\\/"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            control if u32::from(control) < 0x20 => push_units(&mut out, control, how.upper),
            safe if how.html.escapes(safe) => push_units(&mut out, safe, how.upper),
            other if how.ascii_only && !other.is_ascii() => {
                push_units(&mut out, other, how.upper);
            }
            other => out.extend_from_slice(other.encode_utf8(&mut utf8).as_bytes()),
        }
    }
    out
}
