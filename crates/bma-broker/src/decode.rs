//! Content decoding before redaction: `gzip`, `deflate`, `br` or none. Decoding is incremental
//! and fed in small slices, so a compression bomb is caught by the byte cap after at most one
//! slice's output.

use std::io::Write;

use bma_types::Code;

const SLICE: usize = 256;

/// A body decoder for one `content-encoding`.
pub enum Decoder {
    /// No encoding.
    Identity,
    /// `gzip`.
    Gzip(flate2::write::GzDecoder<Vec<u8>>),
    /// `deflate` (zlib).
    Deflate(flate2::write::ZlibDecoder<Vec<u8>>),
    /// `br`.
    Brotli(Box<brotli_decompressor::DecompressorWriter<Vec<u8>>>),
}

impl Decoder {
    /// The decoder for a `content-encoding` value. Anything else cannot be read, so it cannot
    /// be redacted, and is refused with [`Code::HostUnreachable`].
    pub fn for_encoding(encoding: Option<&str>) -> Result<Self, Code> {
        match encoding
            .map(|text| text.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "identity") => Ok(Self::Identity),
            Some("gzip" | "x-gzip") => Ok(Self::Gzip(flate2::write::GzDecoder::new(Vec::new()))),
            Some("deflate") => Ok(Self::Deflate(flate2::write::ZlibDecoder::new(Vec::new()))),
            Some("br") => Ok(Self::Brotli(Box::new(
                brotli_decompressor::DecompressorWriter::new(Vec::new(), 4096),
            ))),
            Some(_) => Err(Code::HostUnreachable),
        }
    }

    /// Decodes `chunk`, calling `sink` with each slice's output. `sink` refuses to stop early.
    pub fn push(
        &mut self,
        chunk: &[u8],
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Code>,
    ) -> Result<(), Code> {
        if let Self::Identity = self {
            return sink(chunk);
        }
        for slice in chunk.chunks(SLICE) {
            let out = match self {
                Self::Identity => return Ok(()),
                Self::Gzip(decoder) => {
                    decoder
                        .write_all(slice)
                        .map_err(|_| Code::HostUnreachable)?;
                    std::mem::take(decoder.get_mut())
                }
                Self::Deflate(decoder) => {
                    decoder
                        .write_all(slice)
                        .map_err(|_| Code::HostUnreachable)?;
                    std::mem::take(decoder.get_mut())
                }
                Self::Brotli(decoder) => {
                    decoder
                        .write_all(slice)
                        .map_err(|_| Code::HostUnreachable)?;
                    std::mem::take(decoder.get_mut())
                }
            };
            sink(&out)?;
        }
        Ok(())
    }

    /// Ends the stream; a truncated encoding is [`Code::HostUnreachable`].
    pub fn finish(&mut self, sink: &mut dyn FnMut(&[u8]) -> Result<(), Code>) -> Result<(), Code> {
        let out = match self {
            Self::Identity => return Ok(()),
            Self::Gzip(decoder) => {
                decoder.try_finish().map_err(|_| Code::HostUnreachable)?;
                std::mem::take(decoder.get_mut())
            }
            Self::Deflate(decoder) => {
                decoder.try_finish().map_err(|_| Code::HostUnreachable)?;
                std::mem::take(decoder.get_mut())
            }
            Self::Brotli(decoder) => {
                decoder.close().map_err(|_| Code::HostUnreachable)?;
                std::mem::take(decoder.get_mut())
            }
        };
        sink(&out)
    }
}
