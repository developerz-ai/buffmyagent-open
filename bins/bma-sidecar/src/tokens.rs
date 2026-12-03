//! [`AppTokens`]: the bearer tokens the app presents. Only their SHA-256 digests are kept, and a
//! presented token is hashed and compared with both in constant time, so neither the length nor
//! the first differing byte of a guess changes how long the answer takes.

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The shortest token accepted at start: 32 bytes. The app's tokens are random (plan 112).
pub const MIN_TOKEN_BYTES: usize = 32;

/// `BROKER_APP_TOKEN` and, during a rotation, `BROKER_APP_TOKEN_NEXT`. `Debug` prints nothing.
#[derive(Clone)]
pub struct AppTokens {
    current: [u8; 32],
    next: [u8; 32],
}

impl AppTokens {
    /// The digests of `current` and `next`. Without `next`, only `current` admits.
    #[must_use]
    pub fn new(current: &[u8], next: Option<&[u8]>) -> Self {
        let current = digest(current);
        let next = next.map_or(current, digest);
        Self { current, next }
    }

    /// True when `presented` is either token. Both comparisons always run.
    #[must_use]
    pub fn admits(&self, presented: &[u8]) -> bool {
        let presented = digest(presented);
        let either = presented.ct_eq(&self.current) | presented.ct_eq(&self.next);
        bool::from(either)
    }
}

impl fmt::Debug for AppTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppTokens(..)")
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
