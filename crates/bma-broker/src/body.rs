//! [`Body`]: a response body as the caller reads it. Decoded, capped and scrubbed by its
//! [`Pipe`], and timed:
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
use crate::pipe::Pipe;
use crate::pool::Held;
use crate::redact::Redactor;

/// A response body. Read it with [`Body::next_chunk`] or [`Body::collect`].
pub struct Body {
    incoming: Option<Incoming>,
    pipe: Pipe,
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
            pipe: Pipe::new(decoder, redactor, max),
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
        self.pipe.redactions()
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
        match frame {
            None => {
                self.incoming = None;
                let out = self.pipe.finish()?;
                self.clean = true;
                Ok(Some(out))
            }
            Some(Err(_)) => Err(Code::HostUnreachable),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => self.pipe.push(&data).map(Some),
                Err(_) => Ok(Some(Bytes::new())),
            },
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
