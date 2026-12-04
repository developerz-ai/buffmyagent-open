//! The refusals of server-initiated requests (`rpc`): queued, at most [`crate::rpc::REFUSALS_MAX`], and
//! written one at a time by one task per session, each write bounded. A server that fills the
//! queue (it sends requests and does not read the answers) is marked broken.

use std::sync::Weak;

use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::rpc::{Fault, REFUSAL_WRITE, Rpc};

impl Rpc {
    /// Answers a server-initiated request with an error, off the reader so a server that does not
    /// read cannot stall it. The queue is bounded: a server that fills it is marked broken.
    pub(crate) fn refuse(&self, id: Value) {
        let line = format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "not supported by this client" } })
        );
        if self.refusals.try_send(line).is_err() && !self.broken() {
            tracing::warn!("a stdio server sent requests faster than it read the refusals: broken");
            self.fail_all(Fault::Flood);
        }
    }
}

/// Writes the queued refusals, one at a time, each bounded; ends with the session.
pub(crate) async fn write_refusals(rpc: Weak<Rpc>, mut queue: mpsc::Receiver<String>) {
    while let Some(line) = queue.recv().await {
        let Some(rpc) = rpc.upgrade() else { break };
        if rpc.broken() {
            continue;
        }
        let _ = tokio::time::timeout(REFUSAL_WRITE, rpc.write(line)).await;
    }
}
