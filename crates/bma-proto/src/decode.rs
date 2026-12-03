//! The versioning rules, applied to a node `request` before any handler sees it.
//!
//! | Case | Outcome |
//! |---|---|
//! | Not an object, unknown `p`, missing or malformed `v` | [`DecodeOutcome::Drop`], counted |
//! | `v` outside the helper's `min..=max` | `X_HELPER_UNSUPPORTED` |
//! | Unknown `t`, or a `t` the node may not send | `X_HELPER_UNSUPPORTED` |
//! | Helper below `min_helper_version` | only `ping`, `kill`, `resume`, `update.check`; else `X_HELPER_UPDATE_REQUIRED` |
//! | Unknown field in a body | ignored by the body's type, except `exec`, which is strict |

use std::sync::atomic::{AtomicU64, Ordering};

use bma_types::Code;
use serde_json::{Map, Value};

use crate::envelope::{Envelope, PROTOCOL, Protocol, Reply, VERSION};
use crate::registry::{self, Direction};

/// What this helper speaks, and whether the node said it is too old (`hello.result`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub min: u32,
    pub max: u32,
    /// The helper's version is below the node's `min_helper_version`.
    pub update_required: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min: VERSION,
            max: VERSION,
            update_required: false,
        }
    }
}

/// Why a frame was dropped without an answer at this layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Not JSON, or not a JSON object.
    NotAnObject,
    /// `p` is missing or not `"bma.helper"`.
    UnknownProtocol,
    /// `v` is missing, or not a positive integer.
    NoVersion,
}

/// What [`decode`] made of a frame.
#[derive(Clone, Debug, PartialEq)]
pub enum DecodeOutcome {
    /// A message this helper may handle.
    Accept(Envelope),
    /// Answer with this reply and do nothing else.
    Refuse(Reply),
    /// Not this protocol's: count it and do not act on it.
    Drop(DropReason),
}

/// Dropped frames, counted. Shared by every reader of one tunnel.
#[derive(Debug, Default)]
pub struct Drops(AtomicU64);

impl Drops {
    /// Counts one dropped frame.
    pub fn record(&self, _reason: DropReason) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Frames dropped so far.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A node `request` frame read under `policy`.
#[must_use]
pub fn decode(frame: &Value, policy: &Policy) -> DecodeOutcome {
    let Value::Object(raw) = frame else {
        return DecodeOutcome::Drop(DropReason::NotAnObject);
    };
    if raw.get("p").and_then(Value::as_str) != Some(PROTOCOL) {
        return DecodeOutcome::Drop(DropReason::UnknownProtocol);
    }
    let Some(v) = raw
        .get("v")
        .and_then(Value::as_u64)
        .filter(|v| *v >= 1)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return DecodeOutcome::Drop(DropReason::NoVersion);
    };
    let t = raw.get("t").and_then(Value::as_str).unwrap_or("");
    if v < policy.min || v > policy.max {
        return DecodeOutcome::Refuse(Reply::refused(t, Code::HelperUnsupported));
    }
    let Some(kind) = registry::lookup(t).filter(|kind| kind.direction == Direction::NodeRequest)
    else {
        return DecodeOutcome::Refuse(Reply::refused(t, Code::HelperUnsupported));
    };
    if policy.update_required && !kind.while_update_required {
        return DecodeOutcome::Refuse(Reply::refused(t, Code::HelperUpdateRequired));
    }
    let body = match raw.get("body") {
        None => Map::new(),
        Some(Value::Object(body)) => body.clone(),
        Some(_) => return DecodeOutcome::Refuse(Reply::refused(t, Code::HelperUnsupported)),
    };
    DecodeOutcome::Accept(Envelope {
        p: Protocol::BmaHelper,
        v,
        t: kind.t.to_owned(),
        body,
    })
}

/// [`decode`] over the text of a frame. Text that is not JSON is dropped.
#[must_use]
pub fn decode_text(text: &str, policy: &Policy) -> DecodeOutcome {
    match serde_json::from_str::<Value>(text) {
        Ok(frame) => decode(&frame, policy),
        Err(_) => DecodeOutcome::Drop(DropReason::NotAnObject),
    }
}
