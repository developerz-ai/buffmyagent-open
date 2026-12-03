//! base64url without padding (RFC 4648 section 5), strict: one spelling per byte string, so a
//! padded, mixed-alphabet or non-zero-tail text is refused rather than repaired.

use zeroize::Zeroizing;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `bytes`. The output is zeroized when dropped: it may be a secret.
#[must_use]
pub fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for index in 0..=chunk.len() {
            let sextet = (n >> (18 - 6 * index)) & 63;
            out.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    out
}

fn value(byte: u8) -> Option<u32> {
    ALPHABET
        .iter()
        .position(|digit| *digit == byte)
        .and_then(|at| u32::try_from(at).ok())
}

/// Decodes strict base64url. `None` for any other spelling.
#[must_use]
pub fn decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() / 4 * 3 + 2));
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (index, byte) in chunk.iter().enumerate() {
            n |= value(*byte)? << (18 - 6 * index);
        }
        let produced = chunk.len() - 1;
        let decoded = n.to_be_bytes();
        // Bits past the last whole byte are zero: one text per byte string.
        let unused = match produced {
            1 => n & 0xffff,
            2 => n & 0xff,
            _ => 0,
        };
        if unused != 0 {
            return None;
        }
        out.extend_from_slice(&decoded[1..=produced]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_length_and_refuses_other_spellings() {
        let data: Vec<u8> = (0..=255u8).collect();
        for len in 0..40 {
            let text = encode(&data[..len]);
            assert_eq!(decode(&text).unwrap()[..], data[..len], "len {len}");
        }
        assert_eq!(&*encode(b"\xfb\xff"), "-_8");
        for bad in ["A", "AB==", "AB+/", "AB/", "AF", "AAB", "A A", "AAAAA"] {
            assert!(decode(bad).is_none(), "{bad}");
        }
        assert_eq!(decode("AA").unwrap()[..], [0u8]);
    }
}
