//! Where random bytes come from. Every operation that needs them takes a [`Random`], so the
//! known-answer vectors can replay a fixed stream and production uses the operating system's.

use bma_types::Code;

/// A source of random bytes.
pub trait Random {
    /// Fills `out` with random bytes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when no randomness can be had. Nothing is sealed then.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code>;
}

/// The operating system's generator (`getrandom`; `crypto.getRandomValues` in a browser).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        getrandom::fill(out).map_err(|_| Code::SecretSourceUnavailable)
    }
}

/// Random bytes as a fixed-size array.
pub(crate) fn array<const N: usize>(random: &mut dyn Random) -> Result<[u8; N], Code> {
    let mut out = [0u8; N];
    random.fill(&mut out)?;
    Ok(out)
}
