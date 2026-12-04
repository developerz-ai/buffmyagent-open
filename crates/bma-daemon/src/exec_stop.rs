//! Stopping work on both executors of an enrolment (`104/19`): a drain (`secret.evict`,
//! `Shutdown::Evict`, the kill switch), `exec.cancel { actor | grant }` and a kill switch scoped
//! to a project or to runs. Each executor has its own pools and its own work in flight, so each
//! reaches both.

use bma_broker::Refusal;
use bma_broker::pool::DrainScope;
use bma_capability::Json;
use bma_exec::pools::DrainReport;
use bma_exec::work::{Cancel, KillScope};
use bma_types::{Code, OrgId};
use serde_json::Value;

use crate::exec::Executors;

impl Executors {
    /// Drains `scope` on both executors at once: idle pooled entries close now, busy ones on
    /// release, and calls in scope still running after the hard stop (5 s) are stopped.
    pub async fn drain(&self, scope: &DrainScope) -> DrainReport {
        let (plain, local) = tokio::join!(self.plain.drain(scope), self.local.drain(scope));
        DrainReport {
            in_use: plain.in_use + local.in_use,
            stopped: plain.stopped + local.stopped,
        }
    }

    /// Stops one actor's or grant's queued and running calls on both executors. Answers how many.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a cancel without exactly one of `actor` and `grant`.
    pub fn cancel(&self, cancel: &Cancel) -> Result<usize, Refusal> {
        Ok(self.plain.cancel(cancel)? + self.local.cancel(cancel)?)
    }

    /// The kill switch for `scope` in `org` (review round 3, R3-4): its calls stop now on both
    /// executors. A project's connections are its own, so they are drained too; a run's are
    /// shared with the project's other runs, and a pooled connection holds no run's state, so a
    /// runs kill drains nothing.
    pub async fn kill(&self, org: OrgId, scope: &KillScope) {
        for executor in [&self.plain, &self.local] {
            let connections = executor.pools().works.kill(org, scope);
            if matches!(scope, KillScope::Project(_)) {
                for connection in connections {
                    let scope = DrainScope {
                        org: Some(org),
                        connection: Some(connection),
                        items: Vec::new(),
                    };
                    executor.drain(&scope).await;
                }
            }
        }
    }
}

/// `exec.cancel` of enrolment `org`: `{ org, actor | grant }`, answered `{ cancelled }`.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`: a body that is not a cancel, or one for another org (nothing of
/// one org is reachable from another's tunnel).
pub fn cancel(executors: &Executors, org: OrgId, body: Json) -> Result<Json, Refusal> {
    let cancel: Cancel = serde_json::from_value(Value::Object(body))
        .map_err(|_| Refusal::from(Code::BrokerRequestInvalid))?;
    if cancel.org != org {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("org"));
    }
    let cancelled = executors.cancel(&cancel)?;
    let mut answer = Json::new();
    answer.insert("cancelled".into(), Value::from(cancelled));
    Ok(answer)
}
