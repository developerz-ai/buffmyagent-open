//! What the browser did with a response's `content-encoding` before this core sees the body. It
//! decodes the encodings it knows and passes any other through as it came: such a body cannot
//! be scrubbed, so it is refused, as the native executor refuses it.
//!
//! `zstd` is the one a browser may or may not know, and no browser says which it did: `fetch`
//! answers the same header either way. The body says it. A zstd body is a row of frames and
//! nothing else (RFC 8878, section 3), so what a zstd reader can read starts with the magic of a
//! frame or of a skippable frame, and both are refused.

use std::ops::RangeInclusive;

use bma_types::Code;

/// The magic of a zstd frame, a little-endian number (RFC 8878, section 3.1.1).
const FRAME: u32 = 0xfd2f_b528;
/// The magics of a skippable frame (section 3.1.2).
const SKIPPABLE: RangeInclusive<u32> = 0x184d_2a50..=0x184d_2a5f;

/// Whether `body` starts as a zstd body does.
fn starts_a_frame(body: &[u8]) -> bool {
    let magic = body.first_chunk().map(|magic| u32::from_le_bytes(*magic));
    magic.is_some_and(|magic| magic == FRAME || SKIPPABLE.contains(&magic))
}

/// How a body arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Decoded, or never encoded.
    Plain,
    /// `zstd`: decoded by a browser that knows it (Chrome 123), else as it came.
    MaybeZstd,
}

impl Encoding {
    /// Reads a `content-encoding` value.
    ///
    /// # Errors
    ///
    /// `X_HOST_UNREACHABLE` for an encoding, or a list of them, that not every browser decodes.
    pub fn of(value: Option<&str>) -> Result<Self, Code> {
        let value = value.unwrap_or_default().trim().to_ascii_lowercase();
        match value.as_str() {
            "" | "identity" | "gzip" | "x-gzip" | "deflate" | "br" => Ok(Self::Plain),
            "zstd" => Ok(Self::MaybeZstd),
            _ => Err(Code::HostUnreachable),
        }
    }

    /// Refuses a body the browser passed through encoded. A decoded body that is itself a zstd
    /// file looks the same and is refused too: it cannot be told apart, and it is not read here.
    ///
    /// # Errors
    ///
    /// `X_HOST_UNREACHABLE` for a zstd body that still starts as one.
    pub fn check_decoded(self, body: &[u8]) -> Result<(), Code> {
        if self == Self::MaybeZstd && starts_a_frame(body) {
            return Err(Code::HostUnreachable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encoding_the_browser_does_not_decode_is_refused() {
        for decoded in [None, Some(""), Some("identity"), Some(" GZIP "), Some("br")] {
            assert_eq!(Encoding::of(decoded), Ok(Encoding::Plain), "{decoded:?}");
        }
        for raw in ["compress", "gzip, br", "aes128gcm", "dcb", "x-unknown"] {
            assert_eq!(Encoding::of(Some(raw)), Err(Code::HostUnreachable), "{raw}");
        }
    }

    #[test]
    fn a_zstd_body_must_have_been_decoded() {
        let zstd = Encoding::of(Some("zstd")).unwrap();
        for decoded in [
            &b"{\"ok\":true}"[..],
            b"",
            b"\x28\xb5\x2f",
            b"\x60\x2a\x4d\x18",
        ] {
            assert_eq!(zstd.check_decoded(decoded), Ok(()), "{decoded:?}");
        }
        let raw = [0x28, 0xb5, 0x2f, 0xfd, 0x04];
        assert_eq!(zstd.check_decoded(&raw), Err(Code::HostUnreachable));
    }

    #[test]
    fn a_zstd_body_may_start_with_any_skippable_frame() {
        let zstd = Encoding::of(Some("zstd")).unwrap();
        for low in 0x50..=0x5f {
            // Its length, 1, its one byte, then a frame.
            let raw = [&[low, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 0][..], &[0x28, 0xb5]].concat();
            let refused = zstd.check_decoded(&raw);
            assert_eq!(refused, Err(Code::HostUnreachable), "{low:#x}");
        }
    }

    /// A `.zst` file sent with `content-encoding: zstd` and decoded once: refused on purpose. The
    /// same bytes under no such header are a file like any other.
    #[test]
    fn a_decoded_body_that_is_itself_zstd_is_refused_and_a_file_is_not() {
        let zstd = Encoding::of(Some("zstd")).unwrap();
        for file in [[0x28, 0xb5, 0x2f, 0xfd], [0x50, 0x2a, 0x4d, 0x18]] {
            assert_eq!(zstd.check_decoded(&file), Err(Code::HostUnreachable));
            assert_eq!(Encoding::Plain.check_decoded(&file), Ok(()));
        }
    }
}
