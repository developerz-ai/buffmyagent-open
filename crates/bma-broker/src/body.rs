//! [`Body`]: a response body as the caller reads it. Decoded, capped, scrubbed, and timed:
//! idle between chunks and the call's deadline. A pooled response's body holds its connection:
//! dropped after a clean end it goes back to the pool, otherwise it is closed.

use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use bma_types::Code;
use bytes::Bytes;
use hyper::body::{Body as _, Incoming};
use tokio::time::Instant;

use crate::decode::Decoder;
use crate::limits::{DECODE_RATIO, RATIO_FLOOR};
use crate::pool::Held;
use crate::redact::Redactor;

/// A response body. Read it with [`Body::next_chunk`] or [`Body::collect`].
pub struct Body {
    incoming: Option<Incoming>,
    decoder: Decoder,
    redactor: Redactor,
    meter: Meter,
    idle: Duration,
    deadline: Instant,
    done: bool,
    /// The stream ended and the decoder finished: the connection may carry another request.
    clean: bool,
    held: Option<Held>,
}

impl Body {
    pub(crate) fn new(
        incoming: Incoming,
        decoder: Decoder,
        redactor: Redactor,
        max: u64,
        idle: Duration,
        deadline: Instant,
    ) -> Self {
        Self {
            incoming: Some(incoming),
            decoder,
            redactor,
            meter: Meter {
                encoded: 0,
                decoded: 0,
                max,
            },
            idle,
            deadline,
            done: false,
            clean: false,
            held: None,
        }
    }

    /// The next scrubbed bytes, `None` at the end. After an error the body is over:
    /// [`Code::HostResponseTooLarge`] past the cap (decoded size, or a decoded size over 100
    /// times the encoded one), [`Code::HostTimeout`] when idle or past the deadline,
    /// [`Code::HostUnreachable`] when the connection or the encoding breaks.
    pub async fn next_chunk(&mut self) -> Option<Result<Bytes, Code>> {
        while !self.done {
            match self.step().await {
                Ok(Some(bytes)) if bytes.is_empty() => {}
                Ok(Some(bytes)) => return Some(Ok(bytes)),
                Ok(None) => self.done = true,
                Err(code) => {
                    self.done = true;
                    self.incoming = None;
                    return Some(Err(code));
                }
            }
        }
        None
    }

    /// The whole body. Bounded by the cap the call set.
    pub async fn collect(mut self) -> Result<Bytes, Code> {
        let mut all = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            all.extend_from_slice(&chunk?);
        }
        Ok(Bytes::from(all))
    }

    /// Keeps the pooled connection this body arrives on.
    pub(crate) fn hold(&mut self, held: Option<Held>) {
        self.held = held;
    }

    /// True once the body was read to its end without an error.
    #[must_use]
    pub fn ended_clean(&self) -> bool {
        self.clean
    }

    /// Replacements the redactor made in the body so far.
    #[must_use]
    pub fn redactions(&self) -> u64 {
        self.redactor.count()
    }

    /// One frame: `Some(bytes)` (maybe empty), or `None` once the stream and the redactor's
    /// held bytes are drained.
    async fn step(&mut self) -> Result<Option<Bytes>, Code> {
        let Some(incoming) = self.incoming.as_mut() else {
            return Ok(None);
        };
        let wait = self
            .idle
            .min(self.deadline.saturating_duration_since(Instant::now()));
        let frame =
            tokio::time::timeout(wait, poll_fn(|cx| Pin::new(&mut *incoming).poll_frame(cx)))
                .await
                .map_err(|_| Code::HostTimeout)?;
        let mut decoded = Vec::new();
        match frame {
            None => {
                self.incoming = None;
                // An empty body (a `HEAD`, a 204 or 304 with the GET's headers) has no stream
                // to finish, whatever its `content-encoding` says.
                if self.meter.encoded > 0 {
                    let meter = &mut self.meter;
                    self.decoder
                        .finish(&mut |bytes| meter.take(bytes, &mut decoded))?;
                }
                let mut out = self.redactor.push(&decoded).to_vec();
                out.extend_from_slice(&self.redactor.finish());
                self.clean = true;
                Ok(Some(Bytes::from(out)))
            }
            Some(Err(_)) => Err(Code::HostUnreachable),
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    return Ok(Some(Bytes::new()));
                };
                self.meter.encoded += data.len() as u64;
                let meter = &mut self.meter;
                self.decoder
                    .push(&data, &mut |bytes| meter.take(bytes, &mut decoded))?;
                Ok(Some(self.redactor.push(&decoded)))
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some(held) = self.held.take()
            && self.clean
        {
            held.lease.release(held.sender);
        }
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
}
