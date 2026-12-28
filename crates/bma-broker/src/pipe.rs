//! [`Pipe`]: what every response body goes through, whichever transport carried it: decoded,
//! capped (the decoded size, a decoded size over 100 times the encoded one, and input that runs
//! ahead of what it decodes to) and scrubbed.
//! The native [`Body`](crate::Body) feeds it hyper's frames; the WebAssembly core feeds it the
//! chunks of the browser's stream. One copy of the caps and the redactor for both.
//!
//! Both read what an upstream wrote, so each step runs [`contained`]: a panic in it ends this body
//! as a broken encoding does, and no other call. [`decode_whole`] reads a body the caller wrote,
//! for the gate, under the same rule.

use bma_types::Code;
use bma_types::contain::{Alone, contained};
use bytes::Bytes;

use crate::decode::Decoder;
use crate::limits::{DECODE_RATIO, ENCODED_RATIO, RATIO_FLOOR};
use crate::redact::Redactor;

/// A body's decoder, meter and redactor. Push chunks in order, then [`Pipe::finish`].
pub struct Pipe {
    /// Moved into each step and back. Gone once a step panicked.
    parts: Option<Parts>,
    redactions: u64,
}

struct Parts {
    decoder: Decoder,
    redactor: Redactor,
    meter: Meter,
}

/// One step of one body: its parts, and the chunk it reads.
struct Step<'a> {
    parts: Parts,
    chunk: Option<&'a [u8]>,
}

/// The parts are this body's own, and the chunk is only read.
impl Alone for Step<'_> {}

/// A whole body and its decoder.
struct Whole<'a> {
    decoder: Decoder,
    body: &'a [u8],
    max: usize,
}

/// The decoder is this body's own, and the body is only read.
impl Alone for Whole<'_> {}

/// `body` decoded with `decoder`, for a reader of it: at most `max` bytes, counted as they come
/// out, so a small body that decodes to a large one costs no more than `max`. Nothing is scrubbed.
///
/// # Errors
///
/// [`Code::HostResponseTooLarge`] past `max`, [`Code::HostUnreachable`] for an encoding that is
/// broken or cut short, or that ends before the body does.
pub fn decode_whole(decoder: Decoder, body: &[u8], max: usize) -> Result<Vec<u8>, Code> {
    let whole = Whole { decoder, body, max };
    contained(whole, |mut whole| {
        let mut out = Vec::new();
        let mut take = |bytes: &[u8]| {
            if bytes.len() > whole.max - out.len() {
                return Err(Code::HostResponseTooLarge);
            }
            out.extend_from_slice(bytes);
            Ok(())
        };
        whole.decoder.push(whole.body, &mut take)?;
        whole.decoder.finish(&mut take)?;
        Ok(out)
    })
    .map_err(|_| Code::HostUnreachable)?
}

impl Pipe {
    /// A pipe that decodes with `decoder`, refuses past `max` decoded bytes, and scrubs with
    /// `redactor`.
    #[must_use]
    pub fn new(decoder: Decoder, redactor: Redactor, max: u64) -> Self {
        Self {
            parts: Some(Parts {
                decoder,
                redactor,
                meter: Meter {
                    encoded: 0,
                    decoded: 0,
                    max,
                },
            }),
            redactions: 0,
        }
    }

    /// The scrubbed bytes of one encoded chunk, maybe empty: the redactor holds back a tail that
    /// could be the start of a secret.
    ///
    /// # Errors
    ///
    /// [`Code::HostResponseTooLarge`] past the cap or a ratio, [`Code::HostUnreachable`] for a
    /// broken encoding.
    pub fn push(&mut self, data: &[u8]) -> Result<Bytes, Code> {
        self.step(Some(data))
    }

    /// The end of the stream: the decoder's last bytes and the redactor's held tail.
    ///
    /// # Errors
    ///
    /// As [`Pipe::push`].
    pub fn finish(&mut self) -> Result<Bytes, Code> {
        self.step(None)
    }

    /// Replacements the redactor made so far.
    #[must_use]
    pub fn redactions(&self) -> u64 {
        self.redactions
    }

    fn step(&mut self, chunk: Option<&[u8]>) -> Result<Bytes, Code> {
        let parts = self.parts.take().ok_or(Code::HostUnreachable)?;
        let (parts, out) = contained(Step { parts, chunk }, |Step { mut parts, chunk }| {
            let out = match chunk {
                Some(data) => parts.push(data),
                None => parts.finish(),
            };
            (parts, out)
        })
        .map_err(|_| Code::HostUnreachable)?;
        self.redactions = parts.redactor.count();
        self.parts = Some(parts);
        out
    }
}

impl Parts {
    fn push(&mut self, data: &[u8]) -> Result<Bytes, Code> {
        self.meter.encoded += data.len() as u64;
        let mut decoded = Vec::new();
        let meter = &mut self.meter;
        self.decoder
            .push(data, &mut |bytes| meter.take(bytes, &mut decoded))?;
        self.meter.check_encoded()?;
        Ok(self.redactor.push(&decoded))
    }

    fn finish(&mut self) -> Result<Bytes, Code> {
        let mut decoded = Vec::new();
        // An empty body (a `HEAD`, a 204 or 304 with the GET's headers) has no stream to finish,
        // whatever its `content-encoding` says.
        if self.meter.encoded > 0 {
            let meter = &mut self.meter;
            self.decoder
                .finish(&mut |bytes| meter.take(bytes, &mut decoded))?;
        }
        let mut out = self.redactor.push(&decoded).to_vec();
        out.extend_from_slice(&self.redactor.finish());
        Ok(Bytes::from(out))
    }
}

/// Counts encoded and decoded bytes against the cap and the ratio.
struct Meter {
    encoded: u64,
    decoded: u64,
    max: u64,
}

impl Meter {
    /// Appends decoded `bytes` to `out`, refusing past the cap or the ratio.
    fn take(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Code> {
        self.decoded += bytes.len() as u64;
        let ratio_broken =
            self.decoded > RATIO_FLOOR && self.decoded > self.encoded.saturating_mul(DECODE_RATIO);
        if self.decoded > self.max || ratio_broken {
            return Err(Code::HostResponseTooLarge);
        }
        out.extend_from_slice(bytes);
        Ok(())
    }

    /// Refuses input that runs ahead of what it decodes to, such as a row of empty blocks.
    fn check_encoded(&self) -> Result<(), Code> {
        if self.encoded > RATIO_FLOOR + self.decoded.saturating_mul(ENCODED_RATIO) {
            return Err(Code::HostResponseTooLarge);
        }
        Ok(())
    }
}
