//! The frames the helper sends on its own: `hello` after every connect, `status` every 60 s and
//! after a gate change, both from live state; and what the node's `hello.result` changes.
//!
//! | `hello.result` field | Effect |
//! |---|---|
//! | `min_helper_version` above ours | only `ping`, `kill`, `resume`, `update.check` are answered |
//! | `server_time` | the clock skew `doctor` shows |
//! | `evict` | the items' cached values are dropped and every capability is told |
//! | `messages` | kept for `doctor` |

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bma_approval::encoding::b64u_decode;
use bma_approval::sig::key_id;
use bma_capability::{Host, Probe, Shutdown};
use bma_proto::Envelope;
use bma_proto::VERSION;
use bma_proto::messages::{
    Capabilities, GateSet, Hello, HelloResult, MAX_GATE_COUNTER, ProtoRange, Status, UpdatePrefs,
};
use serde_json::Value;

use crate::enrolment::EnrolmentCtx;

/// The helper's version, as `hello` and `status` report it.
pub const HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How often `status` goes out.
pub const STATUS_EVERY: Duration = Duration::from_secs(60);

/// What the node said about the link, for `doctor`.
#[derive(Default)]
pub struct Link {
    skew_ms: AtomicI64,
    since_ms: AtomicU64,
    messages: Mutex<Vec<String>>,
}

impl Link {
    /// The node's clock minus ours at the last `hello.result`, in milliseconds.
    #[must_use]
    pub fn skew_ms(&self) -> i64 {
        self.skew_ms.load(Ordering::Relaxed)
    }

    /// The node's notices.
    #[must_use]
    pub fn messages(&self) -> Vec<String> {
        self.messages.lock().map(|m| m.clone()).unwrap_or_default()
    }

    /// Records that the tunnel came online now.
    pub fn online(&self) {
        self.since_ms.store(now_ms(), Ordering::Relaxed);
    }
}

/// Epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Every capability's probe, merged.
#[must_use]
pub fn probe(ctx: &EnrolmentCtx) -> Probe {
    let mut all = Probe::default();
    for built in ctx.capabilities() {
        all.merge(built.capability.probe());
    }
    all
}

// The set's `rev` never passes what the frame may carry as its counter.
const _: () = assert!(bma_approval::gates::MAX_SAFE_INTEGER == MAX_GATE_COUNTER);

/// The `hello` body from live state.
#[must_use]
pub fn hello_body(ctx: &EnrolmentCtx) -> Hello {
    let probe = probe(ctx);
    let gate = ctx.trust.gate();
    let gate_set = gate.gates().map_or(
        GateSet {
            counter: 0,
            sha256: "0".repeat(64),
        },
        |set| GateSet {
            counter: set.rev,
            sha256: set.sha256(),
        },
    );
    let mut approvers: Vec<String> = gate
        .pins()
        .into_iter()
        .flat_map(|pins| pins.pins.iter())
        .filter(|pin| pin.is_active())
        .flat_map(|pin| pin.keys.iter())
        .filter_map(|key| b64u_decode(&key.spki).map(|spki| key_id(&spki)))
        .collect();
    approvers.sort();
    approvers.dedup();
    Hello {
        helper_version: HELPER_VERSION.to_owned(),
        proto: ProtoRange {
            min: VERSION,
            max: VERSION,
        },
        platform: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        capabilities: Capabilities {
            sandbox: probe.sandbox,
            adapters: probe.adapters,
            runtimes: probe.runtimes,
            mcp_runners: probe.mcp_runners,
            db: probe.db,
        },
        paused: ctx.paused().is_some(),
        gate_set,
        approvers,
        update: bma_update::configured().map_or_else(
            || UpdatePrefs {
                channel: bma_update::release::CHANNEL.to_owned(),
                auto: false,
            },
            |updater| UpdatePrefs {
                channel: updater.channel().to_owned(),
                auto: updater.auto(),
            },
        ),
    }
}

/// The `status` body: counts only.
#[must_use]
pub fn status_body(ctx: &EnrolmentCtx) -> Status {
    let probe = probe(ctx);
    Status {
        version: HELPER_VERSION.to_owned(),
        paused: ctx.paused().is_some(),
        runs_active: probe.runs_active,
        mcp_active: probe.mcp_active,
        handles_bytes: probe.handles_bytes,
        exec_in_flight: u32::try_from(ctx.in_flight()).unwrap_or(u32::MAX),
        tunnel_since: ctx.link.since_ms.load(Ordering::Relaxed),
    }
}

fn send<B: serde::Serialize>(ctx: &EnrolmentCtx, t: &str, body: &B) {
    let Some(tunnel) = ctx.tunnel() else {
        return;
    };
    let frame = Envelope::new(t, body).and_then(|envelope| {
        serde_json::to_value(envelope).map_err(|_| bma_types::Code::HelperUnsupported)
    });
    match frame.and_then(|frame| tunnel.send_frame(frame)) {
        Ok(()) => {}
        Err(code) => tracing::debug!(%code, t, "frame not sent"),
    }
}

/// Sends `hello` now.
pub fn send_hello(ctx: &EnrolmentCtx) {
    send(ctx, "hello", &hello_body(ctx));
}

/// Sends `status` now.
pub fn send_status(ctx: &EnrolmentCtx) {
    send(ctx, "status", &status_body(ctx));
}

/// `a.b.c` below `b.c.d`, numerically. A version that does not read as numbers counts as 0.
#[must_use]
pub fn below(ours: &str, minimum: &str) -> bool {
    let parts = |text: &str| -> Vec<u64> {
        text.split(['.', '-', '+'])
            .take(3)
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    };
    parts(ours) < parts(minimum)
}

/// A frame the node pushed. Only `hello.result` is read; anything else is counted and dropped.
pub async fn on_frame(ctx: &EnrolmentCtx, frame: Value) {
    let envelope: Option<Envelope> = serde_json::from_value(frame).ok();
    let Some(envelope) = envelope.filter(|e| e.t == "hello.result") else {
        ctx.drops.record(bma_proto::DropReason::UnknownProtocol);
        return;
    };
    let Ok(result) = envelope.body_as::<HelloResult>() else {
        ctx.drops.record(bma_proto::DropReason::UnknownProtocol);
        return;
    };
    if let Ok(mut policy) = ctx.policy.lock() {
        policy.update_required = below(HELPER_VERSION, &result.min_helper_version);
    }
    let skew = i128::from(result.server_time) - i128::from(now_ms());
    ctx.link
        .skew_ms
        .store(i64::try_from(skew).unwrap_or(i64::MAX), Ordering::Relaxed);
    if let Ok(mut messages) = ctx.link.messages.lock() {
        *messages = result.messages.into_iter().take(16).collect();
    }
    if !result.evict.is_empty() {
        ctx.executors.evict(&result.evict);
        let _ = ctx.stop(&Shutdown::Evict(result.evict)).await;
    }
}
