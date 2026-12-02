//! The byte budget. A tunnel frame is at most [`FRAME_MAX_BYTES`] of JSON, and an envelope that
//! is bigger closes the socket for every call in flight, so the limits below leave room for the
//! tunnel's own wrapper (`{"type":"request","id":"<64>","frame":...}`) with any escaping.

use bma_types::Code;
use serde::Serialize;

/// The device socket's frame cap, in UTF-8 bytes. Fixed upstream, not configurable.
pub const FRAME_MAX_BYTES: usize = 256 * 1024;
/// An envelope rides inline when its serialized size is at most this.
pub const INLINE_MAX_BYTES: usize = 200 * 1024;
/// Raw bytes per `chunk`: 160 KiB as base64, so the chunk envelope stays inline.
pub const CHUNK_RAW_BYTES: usize = 120 * 1024;
/// The largest request a transfer reassembles.
pub const TRANSFER_MAX_BYTES: usize = 40 * 1024 * 1024;
/// A transfer that receives nothing for this long is dropped.
pub const TRANSFER_IDLE_MS: u64 = 60_000;
/// Transfers open at once per enrolment.
pub const TRANSFERS_MAX: usize = 4;
/// A result page read from the handle store, raw bytes (`inline_bytes` ceiling of 104/05).
pub const RESULT_PAGE_MAX_BYTES: usize = 128 * 1024;
/// Added to a message's own deadline for the tunnel request's `deadlineMs`.
pub const TUNNEL_DEADLINE_SLACK_MS: u64 = 5_000;
/// The device socket's deadline ceiling.
pub const TUNNEL_DEADLINE_MAX_MS: u64 = 600_000;

/// The tunnel `deadlineMs` for a message whose own deadline is `message_deadline_ms`.
#[must_use]
pub fn tunnel_deadline_ms(message_deadline_ms: u64) -> u64 {
    message_deadline_ms
        .saturating_add(TUNNEL_DEADLINE_SLACK_MS)
        .min(TUNNEL_DEADLINE_MAX_MS)
}

/// `value` serialized, when it fits inline.
///
/// # Errors
/// `X_HELPER_FRAME_TOO_LARGE` past [`INLINE_MAX_BYTES`]: send it as a transfer, or store it.
/// `X_HELPER_UNSUPPORTED` when it does not serialize.
pub fn inline_text<T: Serialize>(value: &T) -> Result<String, Code> {
    let text = serde_json::to_string(value).map_err(|_| Code::HelperUnsupported)?;
    if text.len() > INLINE_MAX_BYTES {
        return Err(Code::HelperFrameTooLarge);
    }
    Ok(text)
}
