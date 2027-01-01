//! One key's slot in the pool: its server, what that was started with, and who waits for it.

use std::sync::Arc;
use std::time::Duration;

use bma_broker::Refusal;
use bma_capability::Cancel;
use bma_exec::message::WireItem;
use bma_types::Code;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::local::LockRule;
use crate::message::ServerSpec;
use crate::process::Server;
use crate::reach::Held;
use crate::rpc::Fault;

#[derive(Default)]
pub(crate) struct State {
    pub(crate) server: Option<Arc<Server>>,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) failures: u32,
    pub(crate) retry_at: Option<Duration>,
    /// What the person allowed here at its last start.
    pub(crate) allowed: [u8; 32],
    pub(crate) last_used: Duration,
}

/// One key's slot. A stop that forgets the slot retires it, so a start still running in it
/// stops its server instead of publishing it where nothing would reach it again.
#[derive(Default)]
pub(crate) struct Slot {
    pub(crate) state: tokio::sync::Mutex<State>,
    retired: watch::Sender<bool>,
}

impl Slot {
    /// Ends what waits in this slot, and refuses what starts in it.
    pub(crate) fn retire(&self) {
        self.retired.send_replace(true);
    }

    /// # Errors
    ///
    /// `X_HELPER_TIMEOUT`, cause `stopped`, once it was retired.
    pub(crate) fn in_use(&self) -> Result<(), Refusal> {
        if *self.retired.borrow() {
            return Err(stopped());
        }
        Ok(())
    }

    /// Waits for `turn` until `ends`. A cancel ends that wait too, and a stop of this slot: what
    /// waits holds a place in the pool.
    pub(crate) async fn wait<T>(
        &self,
        ends: Instant,
        mut cancel: Cancel,
        turn: impl Future<Output = T>,
    ) -> Result<T, Refusal> {
        let mut retired = self.retired.subscribe();
        tokio::select! {
            turn = tokio::time::timeout_at(ends, turn) => turn.map_err(|_| Fault::Timeout.into()),
            () = cancel.cancelled() => Err(Fault::Cancelled.into()),
            () = async { drop(retired.wait_for(|retired| *retired).await) } => Err(stopped()),
        }
    }
}

fn stopped() -> Refusal {
    Refusal::from(Code::HelperTimeout).with_cause("stopped")
}

/// Why a start gave no server.
pub(crate) enum NoServer {
    /// It never began: the request ended, or was refused, before its program ran. That says nothing
    /// of the server.
    NeverBegan(Refusal),
    /// It failed, or was ended, once it had begun.
    Failed(Refusal),
}

/// What refuses a start once it is being made is a failure of it, unless it says otherwise.
impl<R: Into<Refusal>> From<R> for NoServer {
    fn from(refusal: R) -> Self {
        Self::Failed(refusal.into())
    }
}

/// A server, with the fingerprint and the opening it was spawned with.
pub(crate) type Started = (Arc<Server>, [u8; 32], [u8; 32]);

/// What tells two configurations of one key apart: the environment as declared and the item
/// versions. Literal values are hashed, never kept.
pub(crate) fn fingerprint(
    spec: &ServerSpec,
    items: &[WireItem],
    allowed: [u8; 32],
    held: &Held<'_>,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(held.mode.name());
    if let LockRule::Must(lock) = &held.lock {
        hash.update(lock);
    }
    // An exception made or taken back counts from the next call: the warm server is another one.
    hash.update(allowed);
    for entry in &spec.env {
        for part in [
            Some(entry.name.as_str()),
            entry.value.as_deref(),
            entry.reference.as_deref(),
        ] {
            hash.update(part.unwrap_or("\u{0}none").as_bytes());
            hash.update([0u8]);
        }
        let item = entry.item.map_or(0, |item| item.as_u128());
        hash.update(item.to_be_bytes());
        hash.update([u8::from(entry.revoked)]);
        hash.update(entry.expires_at.unwrap_or(0).to_be_bytes());
    }
    for item in items {
        hash.update(item.item_id.as_u128().to_be_bytes());
        hash.update(item.version.to_be_bytes());
    }
    hash.finalize().into()
}
