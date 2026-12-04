//! Every form of one secret value the redactor scans for: its bytes, their base64, hex and
//! percent encodings, and the escaped spellings of [`crate::escape_forms`].
//!
//! Each form is a copy of the value, so each sits in a buffer that wipes itself when dropped,
//! sized before it is written (a buffer that grows leaves its old allocation behind unwiped).

use base64::Engine;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::escape_forms::{Form, escaped_whole, json_strings, push_percent};
use crate::redact::SHORT_SECRET;

/// `value` in base64 by `engine`, in a buffer of exactly its size.
fn base64_of(value: &[u8], engine: &GeneralPurpose) -> Form {
    let size = base64::encoded_len(value.len(), true).unwrap_or(0);
    let mut out = Zeroizing::new(vec![0u8; size]);
    let written = engine.encode_slice(value, &mut out).unwrap_or(0);
    out.truncate(written);
    out
}

fn hex_of(value: &[u8], upper: bool) -> Form {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 2));
    for byte in value {
        out.extend_from_slice(&[
            digits[usize::from(byte >> 4)],
            digits[usize::from(byte & 15)],
        ]);
    }
    out
}

/// Every form of `value`. Duplicates are the caller's to drop.
pub(crate) fn encodings(value: &[u8]) -> Vec<Form> {
    let mut forms = vec![Zeroizing::new(value.to_vec())];
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        forms.push(base64_of(value, engine));
    }
    for upper in [false, true] {
        forms.push(percent_encode(value, upper));
        forms.push(hex_of(value, upper));
    }
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        forms.extend(embedded_base64(value, engine));
    }
    forms.extend(escaped_whole(value));
    forms.extend(json_strings(value));
    forms
}

/// The base64 characters that depend on `value` alone when it sits inside a larger encoded text
/// (`Bearer <secret>`, a JSON document), at each of the three byte offsets modulo 3: the
/// characters that mix in a neighbouring byte are dropped at both ends. Forms under
/// [`SHORT_SECRET`] characters are left out: in unrelated base64 they would match too much. So a
/// secret of 4 or 5 bytes gets no embedded form at all; it is scrubbed only whole and in its
/// plain encodings, under the `short_secret` warning.
fn embedded_base64(value: &[u8], engine: &GeneralPurpose) -> Vec<Form> {
    (0..3usize)
        .filter_map(|shift| {
            let mut shifted = Zeroizing::new(Vec::with_capacity(shift + value.len()));
            shifted.resize(shift, 0);
            shifted.extend_from_slice(value);
            let encoded = base64_of(&shifted, engine);
            let first = (8 * shift).div_ceil(6);
            let last = 8 * shifted.len() / 6;
            let form = Zeroizing::new(encoded.get(first..last)?.to_vec());
            (form.len() >= SHORT_SECRET).then_some(form)
        })
        .collect()
}

/// Every byte but the RFC 3986 unreserved set as `%XX`, in lower or upper case hex.
pub(crate) fn percent_encode(value: &[u8], upper: bool) -> Form {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 3));
    for byte in value {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            out.push(*byte);
        } else {
            push_percent(&mut out, *byte, upper);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand-written encoders against the libraries they replaced.
    #[test]
    fn the_forms_are_the_encodings_the_libraries_write() {
        let value: Vec<u8> = (0..=255u8).chain(*b"tail").collect();
        for cut in [0, 1, 2, 3, 100, value.len()] {
            let value = &value[..cut];
            assert_eq!(*hex_of(value, false), hex::encode(value).into_bytes());
            assert_eq!(*hex_of(value, true), hex::encode_upper(value).into_bytes());
            for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
                assert_eq!(*base64_of(value, engine), engine.encode(value).into_bytes());
            }
        }
        assert_eq!(*percent_encode(b"a/b c~", false), b"a%2fb%20c~");
        assert_eq!(*percent_encode(b"a/b c~", true), b"a%2Fb%20c~");
    }
}
