//! What the browser did with a response's `content-encoding` before this core sees the body. It
//! decodes the encodings it knows and passes any other through as it came: such a body cannot
//! be scrubbed, so it is refused, as the native executor refuses it.

use bma_types::Code;

/// The start of a zstd frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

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

    /// Refuses a body the browser passed through encoded.
    ///
    /// # Errors
    ///
    /// `X_HOST_UNREACHABLE` for a zstd body that still starts as one.
    pub fn check_decoded(self, body: &[u8]) -> Result<(), Code> {
        if self == Self::MaybeZstd && body.starts_with(&ZSTD_MAGIC) {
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
        assert_eq!(zstd.check_decoded(b"{\"ok\":true}"), Ok(()));
        let raw = [0x28, 0xb5, 0x2f, 0xfd, 0x04];
        assert_eq!(zstd.check_decoded(&raw), Err(Code::HostUnreachable));
    }
}
