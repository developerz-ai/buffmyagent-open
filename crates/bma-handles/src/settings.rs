//! The local bounds of the store and the clock it reads.
//!
//! | Setting | Default | Allowed |
//! |---|---|---|
//! | Life of a handle | 24 hours | 1 minute to 7 days |
//! | Bytes per enrolment | 1 GiB | 64 MiB to 16 GiB |
//! | Bytes per handle | 256 MiB | 1 MiB to 256 MiB, and at most the enrolment's bytes |
//! | Time one `handle.search` may take | 5 s | up to 5 s |

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bma_types::Code;

/// One mebibyte.
pub const MIB: u64 = 1024 * 1024;
/// The plaintext bytes of one sealed chunk.
pub const CHUNK: usize = 64 * 1024;
/// The most bytes one read answers.
pub const READ_MAX: usize = 128 * 1024;
/// A result over this goes to the project's file provider when it has one.
pub const PROVIDER_THRESHOLD: u64 = 8 * MIB;
/// The largest object `handle.search` scans.
pub const SEARCH_OBJECT_MAX: u64 = 256 * MIB;

const DAY: u64 = 24 * 60 * 60;
const SEARCH_CAP: Duration = Duration::from_secs(5);

/// The bounds of one enrolment's store. Built by [`Settings::new`], so every value is in range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    ttl_seconds: u64,
    enrolment_bytes: u64,
    handle_bytes: u64,
    search_cap: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ttl_seconds: DAY,
            enrolment_bytes: 1024 * MIB,
            handle_bytes: 256 * MIB,
            search_cap: SEARCH_CAP,
        }
    }
}

impl Settings {
    /// Settings from the person's local values.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` when a value is outside the range the table above allows:
    /// nothing is opened with a bound the helper does not support.
    pub fn new(ttl_seconds: u64, enrolment_bytes: u64, handle_bytes: u64) -> Result<Self, Code> {
        let ttl_ok = (60..=7 * DAY).contains(&ttl_seconds);
        let enrolment_ok = (64 * MIB..=16 * 1024 * MIB).contains(&enrolment_bytes);
        let handle_ok =
            (MIB..=256 * MIB).contains(&handle_bytes) && handle_bytes <= enrolment_bytes;
        if !(ttl_ok && enrolment_ok && handle_ok) {
            return Err(Code::HelperEnrolmentInvalid);
        }
        Ok(Self {
            ttl_seconds,
            enrolment_bytes,
            handle_bytes,
            search_cap: SEARCH_CAP,
        })
    }

    /// The same settings with a shorter search cap (never longer than 5 s).
    #[must_use]
    pub fn with_search_cap(mut self, cap: Duration) -> Self {
        self.search_cap = cap.min(SEARCH_CAP);
        self
    }

    /// Seconds a handle lives.
    #[must_use]
    pub fn ttl_seconds(&self) -> u64 {
        self.ttl_seconds
    }

    /// Bytes the enrolment's local handles may hold together.
    #[must_use]
    pub fn enrolment_bytes(&self) -> u64 {
        self.enrolment_bytes
    }

    /// Bytes one local handle may hold.
    #[must_use]
    pub fn handle_bytes(&self) -> u64 {
        self.handle_bytes
    }

    /// The longest one search runs.
    #[must_use]
    pub fn search_cap(&self) -> Duration {
        self.search_cap
    }
}

/// Seconds since the Unix epoch, injected so a test can move time.
pub trait Clock: Send + Sync {
    /// Now, in seconds.
    fn now(&self) -> u64;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}
