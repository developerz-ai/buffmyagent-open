//! Large requests over many frames. The node sends the serialized request in [`ChunkBody`]
//! pieces of at most [`CHUNK_RAW_BYTES`], each acknowledged, then `exec` with `{ xfer }`.
//!
//! The helper reassembles in memory under fixed caps: [`TRANSFER_MAX_BYTES`] per transfer,
//! [`TRANSFERS_MAX`] at once, dropped after [`TRANSFER_IDLE_MS`] of silence. Any piece out of
//! order, repeated, missing or past the cap refuses the whole transfer and frees it at once.
//! Time is passed in (monotonic milliseconds), so a test runs on a fake clock.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::Code;

use crate::messages::{ChunkBody, ChunkResult, is_xfer_id};
use crate::size::{CHUNK_RAW_BYTES, TRANSFER_IDLE_MS, TRANSFER_MAX_BYTES, TRANSFERS_MAX};

/// The node's half: `bytes` cut into the `chunk` bodies of transfer `xfer`, in order.
///
/// # Errors
/// `X_HELPER_FRAME_TOO_LARGE` past [`TRANSFER_MAX_BYTES`] or for an empty request;
/// `X_HELPER_UNSUPPORTED` for an `xfer` that is not a transfer id.
pub fn split(xfer: &str, bytes: &[u8]) -> Result<Vec<ChunkBody>, Code> {
    if bytes.is_empty() || bytes.len() > TRANSFER_MAX_BYTES {
        return Err(Code::HelperFrameTooLarge);
    }
    let count = bytes.len().div_ceil(CHUNK_RAW_BYTES);
    bytes
        .chunks(CHUNK_RAW_BYTES)
        .enumerate()
        .map(|(seq, data)| {
            let seq = u32::try_from(seq).map_err(|_| Code::HelperFrameTooLarge)?;
            chunk(xfer, seq, seq as usize + 1 == count, data)
        })
        .collect()
}

/// One `chunk` body.
///
/// # Errors
/// `X_HELPER_FRAME_TOO_LARGE` for more than [`CHUNK_RAW_BYTES`] of `data`;
/// `X_HELPER_UNSUPPORTED` for an `xfer` that is not a transfer id.
pub fn chunk(xfer: &str, seq: u32, last: bool, data: &[u8]) -> Result<ChunkBody, Code> {
    if !is_xfer_id(xfer) {
        return Err(Code::HelperUnsupported);
    }
    if data.len() > CHUNK_RAW_BYTES {
        return Err(Code::HelperFrameTooLarge);
    }
    Ok(ChunkBody {
        xfer: xfer.to_owned(),
        seq,
        last,
        data_b64: STANDARD.encode(data),
    })
}

#[derive(Debug)]
struct Transfer {
    next_seq: u32,
    bytes: Vec<u8>,
    seen_ms: u64,
    complete: bool,
}

/// Makes room for `more` bytes in steps of an eighth of what is held (at least one piece), never
/// past [`TRANSFER_MAX_BYTES`]: amortized growth without a doubling buffer's spare half.
fn grow(bytes: &mut Vec<u8>, more: usize) {
    let needed = bytes.len().saturating_add(more);
    if needed <= bytes.capacity() {
        return;
    }
    let step = (bytes.len() / 8).max(CHUNK_RAW_BYTES);
    let target = needed
        .max(bytes.len().saturating_add(step))
        .min(TRANSFER_MAX_BYTES)
        .max(needed);
    bytes.reserve_exact(target - bytes.len());
}

/// The helper's half: every open transfer of one enrolment.
#[derive(Debug, Default)]
pub struct Reassembler {
    open: HashMap<String, Transfer>,
}

impl Reassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One `chunk` received at `now_ms`.
    ///
    /// # Errors
    /// `X_HELPER_FRAME_TOO_LARGE` for a piece out of order, repeated, not base64, over
    /// [`CHUNK_RAW_BYTES`] or past [`TRANSFER_MAX_BYTES`]: the transfer is dropped.
    /// `X_HELPER_BUSY` for a new transfer while [`TRANSFERS_MAX`] are open.
    /// `X_HELPER_UNSUPPORTED` for an `xfer` that is not a transfer id.
    pub fn accept(&mut self, body: &ChunkBody, now_ms: u64) -> Result<ChunkResult, Code> {
        self.sweep(now_ms);
        if !is_xfer_id(&body.xfer) {
            return Err(Code::HelperUnsupported);
        }
        if !self.open.contains_key(&body.xfer) {
            if body.seq != 0 {
                return Err(Code::HelperFrameTooLarge);
            }
            if self.open.len() >= TRANSFERS_MAX {
                return Err(Code::HelperBusy);
            }
        }
        let result = self.append(body, now_ms);
        if result.is_err() {
            self.open.remove(&body.xfer);
        }
        result
    }

    fn append(&mut self, body: &ChunkBody, now_ms: u64) -> Result<ChunkResult, Code> {
        let transfer = self.open.entry(body.xfer.clone()).or_insert(Transfer {
            next_seq: 0,
            bytes: Vec::new(),
            seen_ms: now_ms,
            complete: false,
        });
        if transfer.complete || body.seq != transfer.next_seq {
            return Err(Code::HelperFrameTooLarge);
        }
        // Measured before decoding: base64 is 4 bytes per 3, so an oversized piece is refused
        // without allocating for it.
        if body.data_b64.len() > CHUNK_RAW_BYTES.div_ceil(3) * 4 {
            return Err(Code::HelperFrameTooLarge);
        }
        let data = STANDARD
            .decode(&body.data_b64)
            .map_err(|_| Code::HelperFrameTooLarge)?;
        if data.len() > CHUNK_RAW_BYTES || transfer.bytes.len() + data.len() > TRANSFER_MAX_BYTES {
            return Err(Code::HelperFrameTooLarge);
        }
        grow(&mut transfer.bytes, data.len());
        transfer.bytes.extend_from_slice(&data);
        transfer.next_seq = transfer.next_seq.saturating_add(1);
        transfer.seen_ms = now_ms;
        transfer.complete = body.last;
        Ok(ChunkResult {
            received: transfer.bytes.len() as u64,
        })
    }

    /// The reassembled request of `xfer`, removed from memory, for `exec` with `{ xfer }`.
    ///
    /// # Errors
    /// `X_HELPER_FRAME_TOO_LARGE` when the transfer is unknown, idle past its limit, or its
    /// last piece never arrived: an incomplete transfer is dropped too.
    pub fn take(&mut self, xfer: &str, now_ms: u64) -> Result<Vec<u8>, Code> {
        self.sweep(now_ms);
        match self.open.remove(xfer) {
            Some(mut transfer) if transfer.complete => {
                // The request leaves at its own size: the spare room of the last step is freed.
                transfer.bytes.shrink_to_fit();
                Ok(transfer.bytes)
            }
            _ => Err(Code::HelperFrameTooLarge),
        }
    }

    /// Drops every transfer silent for more than [`TRANSFER_IDLE_MS`] at `now_ms`.
    pub fn sweep(&mut self, now_ms: u64) {
        self.open
            .retain(|_, transfer| now_ms.saturating_sub(transfer.seen_ms) <= TRANSFER_IDLE_MS);
    }

    /// Transfers open now.
    #[must_use]
    pub fn open_transfers(&self) -> usize {
        self.open.len()
    }

    /// Raw bytes held across every open transfer.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.open
            .values()
            .map(|transfer| transfer.bytes.len())
            .sum()
    }
}
