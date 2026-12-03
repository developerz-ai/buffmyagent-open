//! Content decoding before redaction: `gzip`, `deflate`, `br` or none. Every decoder hands its
//! output to the caller's sink in bounded pieces, so the byte cap stops a compression bomb before
//! it is held in memory: gzip and deflate are fed 256-byte slices (at most about 260 KiB out per
//! slice), brotli writes into a fixed 64 KiB buffer.

use std::io::Write;

use bma_types::Code;
use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

const SLICE: usize = 256;
const BROTLI_OUT: usize = 64 * 1024;

/// A sink for decoded bytes. It refuses to stop the stream.
pub type Sink<'a> = dyn FnMut(&[u8]) -> Result<(), Code> + 'a;

/// A body decoder for one `content-encoding`.
pub enum Decoder {
    /// No encoding.
    Identity,
    /// `gzip`.
    Gzip(flate2::write::GzDecoder<Vec<u8>>),
    /// `deflate` (zlib).
    Deflate(flate2::write::ZlibDecoder<Vec<u8>>),
    /// `br`.
    Brotli(Box<Brotli>),
}

/// Brotli's streaming state, with the standard window only (16 MiB at most): the large-window
/// extension would let a header ask for a 1 GiB ring buffer.
pub struct Brotli {
    state: BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>,
    out: Vec<u8>,
    total: usize,
    done: bool,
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
            Some("br") => {
                let mut state = BrotliState::new(
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                );
                state.large_window = false;
                Ok(Self::Brotli(Box::new(Brotli {
                    state,
                    out: vec![0; BROTLI_OUT],
                    total: 0,
                    done: false,
                })))
            }
            Some(_) => Err(Code::HostUnreachable),
        }
    }

    /// Decodes `chunk`, handing the output to `sink` piece by piece.
    pub fn push(&mut self, chunk: &[u8], sink: &mut Sink<'_>) -> Result<(), Code> {
        match self {
            Self::Identity => sink(chunk),
            Self::Gzip(decoder) => feed(decoder, chunk, sink),
            Self::Deflate(decoder) => feed(decoder, chunk, sink),
            Self::Brotli(brotli) => brotli.push(chunk, sink),
        }
    }

    /// Ends a stream that carried at least one encoded byte; a truncated encoding is
    /// [`Code::HostUnreachable`]. A body with no bytes at all (a `HEAD`, a 204) is not finished.
    pub fn finish(&mut self, sink: &mut Sink<'_>) -> Result<(), Code> {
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
            Self::Brotli(brotli) if brotli.done => return Ok(()),
            Self::Brotli(_) => return Err(Code::HostUnreachable),
        };
        sink(&out)
    }
}

/// Writes `chunk` to a flate2 writer in slices, draining its output after each.
fn feed<W: Write + Drain>(decoder: &mut W, chunk: &[u8], sink: &mut Sink<'_>) -> Result<(), Code> {
    for slice in chunk.chunks(SLICE) {
        decoder
            .write_all(slice)
            .map_err(|_| Code::HostUnreachable)?;
        sink(&decoder.drain())?;
    }
    Ok(())
}

trait Drain {
    fn drain(&mut self) -> Vec<u8>;
}

impl Drain for flate2::write::GzDecoder<Vec<u8>> {
    fn drain(&mut self) -> Vec<u8> {
        std::mem::take(self.get_mut())
    }
}

impl Drain for flate2::write::ZlibDecoder<Vec<u8>> {
    fn drain(&mut self) -> Vec<u8> {
        std::mem::take(self.get_mut())
    }
}

impl Brotli {
    fn push(&mut self, chunk: &[u8], sink: &mut Sink<'_>) -> Result<(), Code> {
        let (mut available_in, mut offset_in) = (chunk.len(), 0);
        while available_in > 0 || !self.done {
            if self.done {
                // Bytes after the end of the stream: not a body the broker can vouch for.
                return Err(Code::HostUnreachable);
            }
            let (mut available_out, mut offset_out) = (self.out.len(), 0);
            let result = BrotliDecompressStream(
                &mut available_in,
                &mut offset_in,
                chunk,
                &mut available_out,
                &mut offset_out,
                &mut self.out,
                &mut self.total,
                &mut self.state,
            );
            sink(&self.out[..offset_out])?;
            match result {
                BrotliResult::NeedsMoreOutput => {}
                BrotliResult::NeedsMoreInput => return Ok(()),
                BrotliResult::ResultSuccess => self.done = true,
                BrotliResult::ResultFailure => return Err(Code::HostUnreachable),
            }
        }
        Ok(())
    }
}
