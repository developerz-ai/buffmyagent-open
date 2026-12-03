//! Large requests over many frames (`105/02`'s `chunk`), per enrolment: the pieces go into
//! `bma_proto::chunk::Reassembler` under its caps, then `exec { xfer }` takes the whole request.
//!
//! Copies: each piece is decoded from base64 once and appended to the transfer's buffer; `take`
//! moves that buffer out (no copy) and the executor parses it in place. `bma-exec` then holds the
//! request's base64 body as a string and decodes it into the bytes it sends, so the peak is about
//! the transfer plus the decoded body, measured in `bins/helper/tests/transfer.rs`.

use std::sync::Mutex;
use std::time::Instant;

use bma_proto::chunk::Reassembler;
use bma_proto::messages::{ChunkBody, ChunkResult};
use bma_types::Code;

/// The open transfers of one enrolment, on a monotonic clock.
pub struct Transfers {
    open: Mutex<Reassembler>,
    started: Instant,
}

impl Default for Transfers {
    fn default() -> Self {
        Self {
            open: Mutex::new(Reassembler::new()),
            started: Instant::now(),
        }
    }
}

impl Transfers {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// One `chunk`.
    ///
    /// # Errors
    ///
    /// The reassembler's refusal: the transfer is dropped.
    pub fn accept(&self, body: &ChunkBody) -> Result<ChunkResult, Code> {
        let now = self.now_ms();
        self.open
            .lock()
            .map_err(|_| Code::HelperBusy)?
            .accept(body, now)
    }

    /// The reassembled request of `xfer`, removed.
    ///
    /// # Errors
    ///
    /// `X_HELPER_FRAME_TOO_LARGE` when it is unknown, idle or incomplete.
    pub fn take(&self, xfer: &str) -> Result<Vec<u8>, Code> {
        let now = self.now_ms();
        self.open
            .lock()
            .map_err(|_| Code::HelperBusy)?
            .take(xfer, now)
    }

    /// Transfers open now, and the bytes they hold (counts for `status`).
    #[must_use]
    pub fn held(&self) -> (usize, usize) {
        self.open
            .lock()
            .map_or((0, 0), |open| (open.open_transfers(), open.held_bytes()))
    }

    /// Drops every transfer idle past its limit now: run on the 60 s `status` tick, so an
    /// abandoned transfer does not wait for the next `chunk` to be freed.
    pub fn sweep(&self) {
        let now = self.now_ms();
        self.sweep_at(now);
    }

    /// [`Transfers::sweep`] as if `now_ms` milliseconds had passed since this record began.
    pub fn sweep_at(&self, now_ms: u64) {
        if let Ok(mut open) = self.open.lock() {
            open.sweep(now_ms);
        }
    }

    /// Drops every open transfer (shutdown, kill).
    pub fn clear(&self) {
        if let Ok(mut open) = self.open.lock() {
            *open = Reassembler::new();
        }
    }
}
