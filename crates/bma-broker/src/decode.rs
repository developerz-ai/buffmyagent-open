//! Content decoding before redaction: `gzip`, `deflate`, `br` or none. Every decoder hands its
//! output to the caller's sink in bounded pieces, so the byte cap stops a compression bomb before
//! it is held in memory: gzip is fed 256-byte slices (at most about 260 KiB out per slice),
//! deflate and brotli write into a fixed 64 KiB buffer. Every encoding must reach its end: a
//! truncated stream is refused, never handed over as a whole body.

use std::io::Write;

use bma_types::Code;
use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
use flate2::{Decompress, FlushDecompress, Status};

const SLICE: usize = 256;
const OUT: usize = 64 * 1024;

/// A sink for decoded bytes. It refuses to stop the stream.
pub type Sink<'a> = dyn FnMut(&[u8]) -> Result<(), Code> + 'a;

/// A body decoder for one `content-encoding`.
pub enum Decoder {
    /// No encoding.
    Identity,
    /// `gzip`. Its trailer's CRC and length refuse a cut stream.
    Gzip(Box<flate2::write::GzDecoder<Vec<u8>>>),
    /// `deflate` (zlib).
    Deflate(Box<Zlib>),
    /// `br`.
    Brotli(Box<Brotli>),
}

/// zlib's streaming state. It says when the stream ended, so a cut body is refused.
pub struct Zlib {
    state: Decompress,
    out: Vec<u8>,
    done: bool,
}

/// Brotli's streaming state, standard window only (16 MiB at most): the large-window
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
            Some("gzip" | "x-gzip") => Ok(Self::Gzip(Box::new(flate2::write::GzDecoder::new(
                Vec::new(),
            )))),
            Some("deflate") => Ok(Self::Deflate(Box::new(Zlib {
                state: Decompress::new(true),
                out: vec![0; OUT],
                done: false,
            }))),
            Some("br") => Ok(Self::Brotli(Box::new(Brotli {
                state: BrotliState::new_strict(
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                ),
                out: vec![0; OUT],
                total: 0,
                done: false,
            }))),
            Some(_) => Err(Code::HostUnreachable),
        }
    }

    /// Decodes `chunk`, handing the output to `sink` piece by piece.
    pub fn push(&mut self, chunk: &[u8], sink: &mut Sink<'_>) -> Result<(), Code> {
        match self {
            Self::Identity => sink(chunk),
            Self::Gzip(decoder) => {
                for slice in chunk.chunks(SLICE) {
                    decoder
                        .write_all(slice)
                        .map_err(|_| Code::HostUnreachable)?;
                    sink(&std::mem::take(decoder.get_mut()))?;
                }
                Ok(())
            }
            Self::Deflate(zlib) => zlib.push(chunk, sink),
            Self::Brotli(brotli) => brotli.push(chunk, sink),
        }
    }

    /// Ends a stream that carried at least one encoded byte; a truncated encoding is
    /// [`Code::HostUnreachable`]. A body with no bytes at all (a `HEAD`, a 204) is not finished.
    pub fn finish(&mut self, sink: &mut Sink<'_>) -> Result<(), Code> {
        match self {
            Self::Identity => Ok(()),
            Self::Gzip(decoder) => {
                decoder.try_finish().map_err(|_| Code::HostUnreachable)?;
                sink(&std::mem::take(decoder.get_mut()))
            }
            Self::Deflate(zlib) if zlib.done => Ok(()),
            Self::Brotli(brotli) if brotli.done => Ok(()),
            Self::Deflate(_) | Self::Brotli(_) => Err(Code::HostUnreachable),
        }
    }
}

impl Zlib {
    fn push(&mut self, chunk: &[u8], sink: &mut Sink<'_>) -> Result<(), Code> {
        let mut input = chunk;
        loop {
            if self.done {
                // Bytes after the end of the stream: not a body the broker can vouch for.
                return if input.is_empty() {
                    Ok(())
                } else {
                    Err(Code::HostUnreachable)
                };
            }
            let (read, wrote) = (self.state.total_in(), self.state.total_out());
            let status = self
                .state
                .decompress(input, &mut self.out, FlushDecompress::None)
                .map_err(|_| Code::HostUnreachable)?;
            let consumed =
                usize::try_from(self.state.total_in() - read).map_err(|_| Code::HostUnreachable)?;
            let produced = usize::try_from(self.state.total_out() - wrote)
                .map_err(|_| Code::HostUnreachable)?;
            sink(&self.out[..produced])?;
            input = &input[consumed..];
            self.done = status == Status::StreamEnd;
            let stalled = consumed == 0 && produced == 0;
            if !self.done && stalled && !input.is_empty() {
                // The decoder took nothing and gave nothing: fail closed, never drop input.
                return Err(Code::HostUnreachable);
            }
            if !self.done && (stalled || (input.is_empty() && produced < self.out.len())) {
                return Ok(());
            }
        }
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
