//! What a read answer weighs once it is JSON: a `handle.read` page is budgeted by the length its
//! content takes in the reply, not by the raw bytes it came from, so control characters (escaped
//! to six bytes) or bytes that are not UTF-8 (each a three-byte replacement at most) can never
//! push a reply past the frame cap.

/// The length `raw` takes as a JSON string (quotes included) once read lossily as UTF-8; for bytes
/// that are not UTF-8 an upper bound.
#[must_use]
pub(crate) fn escaped_len(raw: &[u8]) -> u64 {
    let mut len = 2u64;
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            len = len.saturating_add(char_len(c));
        }
        len = len.saturating_add(3u64.saturating_mul(chunk.invalid().len() as u64));
    }
    len
}

fn char_len(c: char) -> u64 {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8() as u64,
    }
}

/// The longest prefix of `raw` whose JSON string fits `cap` bytes, cut between characters.
#[must_use]
pub(crate) fn fit(raw: &[u8], cap: u64) -> usize {
    let mut len = 2u64;
    let mut at = 0usize;
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            len = len.saturating_add(char_len(c));
            if len > cap {
                return at;
            }
            at += c.len_utf8();
        }
        for _ in chunk.invalid() {
            len = len.saturating_add(3);
            if len > cap {
                return at;
            }
            at += 1;
        }
    }
    at
}

/// The length of `value` as JSON.
#[must_use]
pub(crate) fn value_len(value: &serde_json::Value) -> u64 {
    serde_json::to_string(value).map_or(u64::MAX, |text| text.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_length_is_the_serialized_one_and_the_fit_respects_it() {
        for raw in [
            &b"plain"[..],
            b"\x01\x02\"\\\n",
            b"\xff\xfe\xc3",
            "é\u{1}".as_bytes(),
        ] {
            let text = String::from_utf8_lossy(raw);
            let real = serde_json::to_string(&text).unwrap().len() as u64;
            assert!(escaped_len(raw) >= real, "{raw:?}");
            for cap in 2..20 {
                let n = fit(raw, cap);
                let kept = serde_json::to_string(&String::from_utf8_lossy(&raw[..n])).unwrap();
                assert!(kept.len() as u64 <= cap.max(2), "{raw:?} {cap}");
            }
        }
        assert_eq!(escaped_len(b"\x01"), 8);
        assert_eq!(fit(b"abc", 4), 2);
    }
}
