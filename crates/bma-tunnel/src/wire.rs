//! The device socket's wire, the device's half: what a node may send us and what we send it.
//!
//! Implemented from Ultimate's `packages/realtime/src/device-wire.ts` and checked against the
//! fixture file the framework publishes with the package (`wire/device-v1.json`, copied into
//! `tests/fixtures/`). A frame this side cannot read is dropped and counted, never guessed at.

use serde_json::{Map, Value, json};

/// The largest frame either side may send, in UTF-8 bytes. Fixed by the framework.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// The wire version this client speaks. A node's `hello` with a higher `v` is refused.
pub const WIRE_VERSION: u64 = 1;

/// Why a node asks the device to come back later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconnectReason {
    Drain,
    Overload,
    Rebalance,
}

/// A frame a node sends a device.
#[derive(Clone, Debug, PartialEq)]
pub enum NodeFrame {
    /// First frame on every socket. It always names `v`; a hello without it is refused.
    Hello {
        v: u64,
        heartbeat_ms: u64,
        max_frame_bytes: usize,
    },
    /// Work for the device. Exactly one `response` with the same id answers it.
    Request { id: String, frame: Value },
    /// A push, or what the node's `onFrame` answered.
    Frame { frame: Value },
    /// The node refused something we sent. The code is the node's, not one of ours.
    Error { code: String },
    /// Close and dial again after `after_ms`.
    Reconnect {
        v: u64,
        after_ms: u64,
        reason: ReconnectReason,
    },
}

/// A frame the device sends a node.
#[derive(Clone, Debug, PartialEq)]
pub enum DeviceFrame {
    Beat,
    Frame { frame: Value },
    Response { id: String, frame: Value },
}

impl DeviceFrame {
    /// The exact text that goes on the socket.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Beat => json!({ "type": "beat" }),
            Self::Frame { frame } => json!({ "type": "frame", "frame": frame }),
            Self::Response { id, frame } => json!({ "type": "response", "id": id, "frame": frame }),
        }
        .to_string()
    }
}

/// A request or response id: `^[A-Za-z0-9_-]{1,64}$`.
#[must_use]
pub fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A JSON number that is a whole number at least 0, as JavaScript's `Number.isInteger` sees it.
fn whole(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let n = value.as_f64()?;
    // Past 2^53 a float no longer counts whole numbers one by one: refuse rather than round.
    (n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= 9_007_199_254_740_992.0)
        .then_some(n as u64)
}

/// A positive duration or size, rounded up the way a timer reads it. Fractions are allowed.
fn positive(value: &Value) -> Option<u64> {
    let n = value.as_f64()?;
    (n.is_finite() && n > 0.0).then(|| n.ceil().min(u64::MAX as f64) as u64)
}

/// A duration that may be zero.
fn non_negative(value: &Value) -> Option<u64> {
    let n = value.as_f64()?;
    (n.is_finite() && n >= 0.0).then(|| n.ceil().min(u64::MAX as f64) as u64)
}

fn decode_hello(raw: &Map<String, Value>) -> Option<NodeFrame> {
    let heartbeat_ms = positive(raw.get("heartbeatMs")?)?;
    let max_frame_bytes = usize::try_from(positive(raw.get("maxFrameBytes")?)?).ok()?;
    // Required since the framework's 32.0.0: a node's hello names its wire version, and one
    // without `v` is refused (the published `hello-without-v-closes` fixture).
    let v = whole(raw.get("v")?).filter(|v| *v >= 1)?;
    Some(NodeFrame::Hello {
        v,
        heartbeat_ms,
        max_frame_bytes,
    })
}

fn decode_reconnect(raw: &Map<String, Value>) -> Option<NodeFrame> {
    let after_ms = non_negative(raw.get("afterMs")?)?;
    let v = raw.get("v")?.as_f64().filter(|v| v.is_finite())? as u64;
    let reason = match raw.get("reason")?.as_str()? {
        "drain" => ReconnectReason::Drain,
        "overload" => ReconnectReason::Overload,
        "rebalance" => ReconnectReason::Rebalance,
        _ => return None,
    };
    Some(NodeFrame::Reconnect {
        v,
        after_ms,
        reason,
    })
}

/// A node's frame, or `None` for anything this protocol does not speak.
#[must_use]
pub fn decode_node_frame(text: &str) -> Option<NodeFrame> {
    let Value::Object(mut raw) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    match raw.get("type")?.as_str()? {
        "hello" => decode_hello(&raw),
        "request" => {
            let id = raw.get("id")?.as_str().filter(|id| is_id(id))?.to_owned();
            let frame = raw.remove("frame")?;
            Some(NodeFrame::Request { id, frame })
        }
        "frame" => Some(NodeFrame::Frame {
            frame: raw.remove("frame")?,
        }),
        "error" => Some(NodeFrame::Error {
            code: raw.get("code")?.as_str()?.to_owned(),
        }),
        "reconnect" => decode_reconnect(&raw),
        _ => None,
    }
}

/// A device frame as a node reads it. This side never receives one: it exists so the fixtures in
/// both directions run through a decoder, and so the fuzz target covers the device direction.
#[must_use]
pub fn decode_device_frame(text: &str) -> Option<DeviceFrame> {
    let Value::Object(mut raw) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    let kind = raw.get("type")?.as_str()?.to_owned();
    match kind.as_str() {
        "beat" => Some(DeviceFrame::Beat),
        "frame" => Some(DeviceFrame::Frame {
            frame: raw.remove("frame")?,
        }),
        "response" => {
            let id = raw.get("id")?.as_str().filter(|id| is_id(id))?.to_owned();
            Some(DeviceFrame::Response {
                id,
                frame: raw.remove("frame")?,
            })
        }
        _ => None,
    }
}
