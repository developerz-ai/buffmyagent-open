//! A server's standard error: the last [`RING_BYTES`] bytes, for `doctor` on this machine. It is
//! never sent upstream, and it was scrubbed of the server's secrets before it got here.

use std::collections::VecDeque;

/// Bytes kept per server.
pub const RING_BYTES: usize = 64 * 1024;

/// The last bytes a server wrote to its standard error.
#[derive(Debug, Default)]
pub struct Ring {
    bytes: VecDeque<u8>,
}

impl Ring {
    /// Appends one line (or piece of one) and its newline, dropping the oldest bytes past the cap.
    pub fn push(&mut self, piece: &[u8], cut: bool) {
        let tail = &piece[piece.len().saturating_sub(RING_BYTES)..];
        self.bytes.extend(tail);
        if !cut {
            self.bytes.push_back(b'\n');
        }
        let over = self.bytes.len().saturating_sub(RING_BYTES);
        self.bytes.drain(..over);
    }

    /// What is held, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<u8> {
        self.bytes.iter().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ring_keeps_only_the_last_64_kib() {
        let mut ring = Ring::default();
        for _ in 0..100 {
            ring.push(&[b'a'; 4096], false);
        }
        ring.push(b"last", false);
        let held = ring.snapshot();
        assert_eq!(held.len(), RING_BYTES);
        assert!(held.ends_with(b"last\n"));
        ring.push(&vec![b'b'; RING_BYTES * 3], true);
        assert_eq!(ring.snapshot().len(), RING_BYTES);
    }
}
