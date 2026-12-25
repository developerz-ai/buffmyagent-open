//! [`Limits`]: byte caps and timers. Every limit is a number in the request, with a default and
//! a ceiling; a value over the ceiling is lowered to it.

use std::time::Duration;

use bma_types::Code;
use serde::Deserialize;

use crate::error::Refusal;

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

/// `(default, ceiling)` of each limit.
pub const MAX_RESPONSE_BYTES: (u64, u64) = (16 * MIB, 64 * MIB);
/// Bodies larger than this go to a handle (slice 09). ASSUMPTION: 32 KiB, tuned from traffic.
pub const INLINE_BYTES: (u64, u64) = (32 * KIB, 128 * KIB);
/// Idle time between two chunks of a response body, in milliseconds.
pub const IDLE_MS: (u64, u64) = (30_000, 120_000);
/// The request body a caller may send.
pub const REQUEST_BODY_BYTES: (u64, u64) = (8 * MIB, 32 * MIB);
/// The whole call, in milliseconds (`ExecRequest.limits.deadline_ms`).
pub const DEADLINE_MS: (u64, u64) = (30_000, 600_000);
/// A request body this size or smaller is held to be re-sent on a 307 or 308.
pub const REPLAYABLE_BODY_BYTES: u64 = MIB;
/// A decoded body may be at most this many times its encoded size, once past [`RATIO_FLOOR`].
pub const DECODE_RATIO: u64 = 100;
/// Below this many decoded bytes the ratio is not checked: small bodies compress well.
pub const RATIO_FLOOR: u64 = MIB;
/// Past [`RATIO_FLOOR`] encoded bytes a body may be at most this many times what it decodes to.
/// Encoding makes a body smaller, or larger by a few bytes for each piece it was flushed in.
pub const ENCODED_RATIO: u64 = 2;

/// The limits as a request states them. A missing value takes the default.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LimitsInput {
    /// Response body cap, after decoding.
    pub max_response_bytes: Option<u64>,
    /// Inline result size.
    pub inline_bytes: Option<u64>,
    /// Idle between chunks.
    pub idle_ms: Option<u64>,
    /// Request body cap.
    pub request_body_bytes: Option<u64>,
    /// Whole call.
    pub deadline_ms: Option<u64>,
}

/// The limits in force for one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Response body cap, after decoding.
    pub max_response_bytes: u64,
    /// Inline result size.
    pub inline_bytes: u64,
    /// Idle between chunks.
    pub idle: Duration,
    /// Request body cap.
    pub request_body_bytes: u64,
    /// Whole call.
    pub deadline: Duration,
}

fn pick(value: Option<u64>, (default, ceiling): (u64, u64)) -> u64 {
    value.unwrap_or(default).min(ceiling)
}

impl From<LimitsInput> for Limits {
    fn from(input: LimitsInput) -> Self {
        Self {
            max_response_bytes: pick(input.max_response_bytes, MAX_RESPONSE_BYTES),
            inline_bytes: pick(input.inline_bytes, INLINE_BYTES),
            idle: Duration::from_millis(pick(input.idle_ms, IDLE_MS)),
            request_body_bytes: pick(input.request_body_bytes, REQUEST_BODY_BYTES),
            deadline: Duration::from_millis(pick(input.deadline_ms, DEADLINE_MS)),
        }
    }
}

impl Limits {
    /// Refuses a request body of `len` bytes over the cap.
    ///
    /// # Errors
    ///
    /// `X_HOST_RESPONSE_TOO_LARGE` with `meta.side` `request`.
    pub fn check_request_body(&self, len: usize) -> Result<(), Refusal> {
        if len as u64 > self.request_body_bytes {
            return Err(Refusal::from(Code::HostResponseTooLarge).with_meta("side", "request"));
        }
        Ok(())
    }
}

impl Default for Limits {
    fn default() -> Self {
        LimitsInput::default().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_apply_and_ceilings_cap() {
        let limits = Limits::default();
        assert_eq!(limits.max_response_bytes, 16 * MIB);
        assert_eq!(limits.deadline, Duration::from_secs(30));
        let capped = Limits::from(LimitsInput {
            max_response_bytes: Some(u64::MAX),
            inline_bytes: Some(1),
            idle_ms: Some(999_999),
            request_body_bytes: Some(40 * MIB),
            deadline_ms: Some(10_000_000),
        });
        assert_eq!(capped.max_response_bytes, 64 * MIB);
        assert_eq!(capped.inline_bytes, 1);
        assert_eq!(capped.idle, Duration::from_secs(120));
        assert_eq!(capped.request_body_bytes, 32 * MIB);
        assert_eq!(capped.deadline, Duration::from_secs(600));
    }
}
