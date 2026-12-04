//! How much one replica takes on at once: `/v1` calls in flight, and the bytes their bodies may
//! hold. Both are reserved before the handler reads a byte and held until the answer; past
//! either, a call is 503 `X_HELPER_BUSY`.
//!
//! A body's bytes are reserved by its `Content-Length`, which hyper holds the body to. A body of
//! unknown length (chunked) reserves [`BODY_MAX`], the most it may reach.

use std::time::Duration;

use bma_types::Code;
use http::{HeaderMap, StatusCode, header};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::http::{ApiError, BODY_MAX};

/// The most `/v1` calls one replica may be configured to run at once.
pub const MAX_IN_FLIGHT: usize = 65_536;

/// The largest byte budget for bodies in flight: 64 GiB.
pub const MAX_BODY_BUDGET: usize = 64 * 1024 * 1024 * 1024;

/// The limits of one replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `/v1` calls running at once.
    pub max_in_flight: usize,
    /// How long a request body may take to arrive; past it the call is 408.
    pub body_timeout: Duration,
    /// The bytes all bodies in flight may reserve together.
    pub max_body_bytes_in_flight: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_in_flight: 256,
            body_timeout: Duration::from_secs(30),
            max_body_bytes_in_flight: 512 * 1024 * 1024,
        }
    }
}

/// The permits behind [`Limits`].
#[derive(Debug)]
pub struct Admission {
    calls: Semaphore,
    bytes: Semaphore,
}

/// What an admitted call holds until it is answered.
#[derive(Debug)]
pub struct Admitted<'a> {
    _call: SemaphorePermit<'a>,
    _bytes: Option<SemaphorePermit<'a>>,
}

impl Admission {
    /// Permits for `limits`, each capped at what a semaphore can hold.
    #[must_use]
    pub fn new(limits: &Limits) -> Self {
        let cap = |n: usize| n.min(Semaphore::MAX_PERMITS);
        Self {
            calls: Semaphore::new(cap(limits.max_in_flight)),
            bytes: Semaphore::new(cap(limits.max_body_bytes_in_flight)),
        }
    }

    /// The calls and the body bytes still free.
    #[must_use]
    pub fn free(&self) -> (usize, usize) {
        (
            self.calls.available_permits(),
            self.bytes.available_permits(),
        )
    }

    /// One call with a body of `headers`' length.
    ///
    /// # Errors
    ///
    /// 503 `X_HELPER_BUSY`, cause `in flight` or `body bytes`.
    pub fn admit(&self, headers: &HeaderMap) -> Result<Admitted<'_>, ApiError> {
        let busy = |cause| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, Code::HelperBusy, cause);
        let call = self.calls.try_acquire().map_err(|_| busy("in flight"))?;
        let length = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<usize>().ok())
            .unwrap_or(BODY_MAX)
            .min(BODY_MAX);
        let bytes = match u32::try_from(length) {
            Ok(0) => None,
            Ok(length) => Some(
                self.bytes
                    .try_acquire_many(length)
                    .map_err(|_| busy("body bytes"))?,
            ),
            Err(_) => return Err(busy("body bytes")),
        };
        Ok(Admitted {
            _call: call,
            _bytes: bytes,
        })
    }
}
