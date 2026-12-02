//! The reconnect schedule: how long to wait after a socket ends, by how it ended.
//!
//! Pure: no clock, no socket. The client reports how a connection ended and how long it was up,
//! and asks for the next delay. A test drives every row with a fixed random source.
//!
//! | How it ended | Next dial |
//! |---|---|
//! | `reconnect` frame with `afterMs` | after `afterMs`, plus up to 10 percent |
//! | close 1001, a network error, anything not below | full jitter: base 1 s, factor 2, cap 60 s |
//! | close 1008 `replaced` | 5 minutes: another process holds this enrolment, do not fight it |
//! | HTTP 401 on the upgrade | at once with a fresh token; a second 401 in a row is `auth_failed`, cap 15 minutes |
//! | HTTP 429 or 503 | `Retry-After` when present, else the backoff |
//!
//! The backoff resets after 60 s connected: a socket that drops every few seconds keeps growing
//! its delay, which is what spreads a fleet after a deploy.

use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

pub const BASE: Duration = Duration::from_secs(1);
pub const CAP: Duration = Duration::from_secs(60);
pub const AUTH_CAP: Duration = Duration::from_secs(15 * 60);
pub const REPLACED_WAIT: Duration = Duration::from_secs(5 * 60);
/// Connected this long, the next drop starts the backoff from the beginning.
pub const HEALTHY_AFTER: Duration = Duration::from_secs(60);

/// A source of jitter: a number in `[0, 1)`.
pub trait Jitter: Send {
    fn unit(&mut self) -> f64;
}

/// xorshift64*, seeded from the process's random hasher keys. Jitter needs spread, not secrecy.
#[derive(Debug)]
pub struct SeededJitter(u64);

impl Default for SeededJitter {
    fn default() -> Self {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(0x9e37_79b9_7f4a_7c15);
        Self(hasher.finish() | 1)
    }
}

impl Jitter for SeededJitter {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let n = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d);
        (n >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// How a connection, or an attempt at one, ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The node sent `reconnect`.
    Reconnect { after_ms: u64 },
    /// A close frame from the node.
    Closed { code: u16, reason: String },
    /// The upgrade was answered with an HTTP status instead of a socket.
    Refused {
        status: u16,
        retry_after: Option<Duration>,
    },
    /// A network, TLS or protocol failure, or a close with no frame.
    Network,
    /// The node speaks a newer wire than this client.
    WireVersion,
}

/// What to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    pub after: Duration,
    /// Ask the token callback for a new token rather than a cached one.
    pub fresh_token: bool,
    /// Two 401s in a row: the enrolment's credential is not accepted.
    pub auth_failed: bool,
}

/// The schedule's memory: attempts since the last healthy connection, and the last 401.
#[derive(Debug)]
pub struct Schedule<J: Jitter = SeededJitter> {
    attempt: u32,
    unauthorized: u32,
    jitter: J,
}

impl Default for Schedule<SeededJitter> {
    fn default() -> Self {
        Self::new(SeededJitter::default())
    }
}

impl<J: Jitter> Schedule<J> {
    pub fn new(jitter: J) -> Self {
        Self {
            attempt: 0,
            unauthorized: 0,
            jitter,
        }
    }

    /// The upgrade succeeded. Called with how long the socket stayed up once it ends.
    pub fn connected_for(&mut self, up: Duration) {
        self.unauthorized = 0;
        if up >= HEALTHY_AFTER {
            self.attempt = 0;
        }
    }

    /// Full jitter: a uniform delay below `min(cap, base * 2^attempt)`.
    fn backoff(&mut self, cap: Duration) -> Duration {
        let ceiling = BASE
            .checked_mul(1u32 << self.attempt.min(20))
            .map_or(cap, |d| d.min(cap));
        self.attempt = self.attempt.saturating_add(1);
        ceiling.mul_f64(self.jitter.unit())
    }

    fn plain(after: Duration) -> Next {
        Next {
            after,
            fresh_token: false,
            auth_failed: false,
        }
    }

    /// The delay before the next dial, by how the last one ended.
    pub fn next(&mut self, ended: &Ended) -> Next {
        if !matches!(ended, Ended::Refused { status: 401, .. }) {
            self.unauthorized = 0;
        }
        match ended {
            Ended::Reconnect { after_ms } => {
                let after = Duration::from_millis(*after_ms);
                let spread = after.mul_f64(0.1 * self.jitter.unit());
                Self::plain(after + spread)
            }
            Ended::Closed { code: 1008, reason } if reason == "replaced" => {
                Self::plain(REPLACED_WAIT)
            }
            Ended::Refused { status: 401, .. } => {
                self.unauthorized += 1;
                if self.unauthorized == 1 {
                    return Next {
                        after: Duration::ZERO,
                        fresh_token: true,
                        auth_failed: false,
                    };
                }
                Next {
                    after: self.backoff(AUTH_CAP),
                    fresh_token: true,
                    auth_failed: true,
                }
            }
            Ended::Refused {
                status: 429 | 503,
                retry_after: Some(wait),
            } => Self::plain((*wait).min(AUTH_CAP)),
            _ => {
                let after = self.backoff(CAP);
                Self::plain(after)
            }
        }
    }
}
