//! [`Pipe`]: what every response body goes through, whichever transport carried it: decoded,
//! capped (the decoded size, a decoded size over 100 times the encoded one, and input that runs
//! ahead of what it decodes to) and scrubbed.
//! The native [`Body`](crate::Body) feeds it hyper's frames; the WebAssembly core feeds it the
//! chunks of the browser's stream. One copy of the caps and the redactor for both.

use bma_types::Code;
use bytes::Bytes;

use crate::decode::Decoder;
use crate::limits::{DECODE_RATIO, ENCODED_RATIO, RATIO_FLOOR};
use crate::redact::Redactor;

/// A body's decoder, meter and redactor. Push chunks in order, then [`Pipe::finish`].
pub struct Pipe {
    decoder: Decoder,
    redactor: Redactor,
    meter: Meter,
}

impl Pipe {
    /// A pipe that decodes with `decoder`, refuses past `max` decoded bytes, and scrubs with
    /// `redactor`.
    #[must_use]
    pub fn new(decoder: Decoder, redactor: Redactor, max: u64) -> Self {
        Self {
            decoder,
            redactor,
            meter: Meter {
                encoded: 0,
                decoded: 0,
                max,
            },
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
        self.meter.encoded += data.len() as u64;
        let mut decoded = Vec::new();
        let meter = &mut self.meter;
        self.decoder
            .push(data, &mut |bytes| meter.take(bytes, &mut decoded))?;
        self.meter.check_encoded()?;
        Ok(self.redactor.push(&decoded))
    }

    /// The end of the stream: the decoder's last bytes and the redactor's held tail.
    ///
    /// # Errors
    ///
    /// As [`Pipe::push`].
    pub fn finish(&mut self) -> Result<Bytes, Code> {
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

    /// Replacements the redactor made so far.
    #[must_use]
    pub fn redactions(&self) -> u64 {
        self.redactor.count()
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
