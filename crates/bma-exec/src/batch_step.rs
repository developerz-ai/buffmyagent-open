//! One batch step once it may start: a worker's turn, bounded and cancellable, then the call
//! through `Executor::run_entered` or, for a `resolved` step, its decision.

use bma_types::{Code, OrgId};
use serde_json::Value;
use tokio::time::Instant;

use crate::batch_message::{Policy, StepResult};
use crate::batch_run::{done, refused, skipped};
use crate::executor::Executor;
use crate::pools::full;
use crate::result::ExecResult;
use crate::work::{Entered, stop_refusal};

/// One step ready to start.
pub(crate) struct Job {
    pub index: usize,
    pub id: String,
    pub org: OrgId,
    pub json: Value,
    pub policy: Policy,
    pub filled: bool,
    pub tainted: bool,
    pub deadline: Instant,
}

/// One step: a worker's turn, then the call or its decision. The wait for the turn ends at the
/// batch's deadline (`skipped`), after the acquire wait (`X_HELPER_BUSY` with `meta.pool` and
/// `retry_after_ms`, as a full pool), or when the step's work is cancelled or drained.
pub(crate) async fn one(
    exec: &Executor,
    entered: Option<Entered>,
    job: Job,
) -> (usize, StepResult) {
    let Job {
        index,
        id,
        org,
        mut json,
        policy,
        filled,
        deadline,
        ..
    } = job;
    let tainted = job.tainted || filled;
    if let Some(object) = json.as_object_mut() {
        if filled {
            object.insert("tainted_input".into(), Value::Bool(true));
        }
        if tainted {
            object.insert("session_tainted".into(), Value::Bool(true));
        }
    }
    let wait = exec.pools.acquire_wait();
    let until = deadline.min(Instant::now() + wait);
    let turn = tokio::time::timeout_at(until, exec.pools.fair.turn(org));
    let stopped = async {
        match &entered {
            Some(entered) => entered.stop.stopped().await,
            None => std::future::pending().await,
        }
    };
    // Biased, the stop first: a step whose work was cancelled while it waited never starts,
    // even when its worker is free at the same instant.
    let _turn = tokio::select! {
        biased;
        code = stopped => return (index, refused(&id, &stop_refusal(code), tainted)),
        turn = turn => match turn {
            Ok(Ok(turn)) => turn,
            Ok(Err(refusal)) => return (index, refused(&id, &refusal, tainted)),
            Err(_) if Instant::now() >= deadline => {
                return (index, skipped(&id, "deadline", tainted));
            }
            Err(_) => return (index, refused(&id, &full(Code::HelperBusy, wait), tainted)),
        },
    };
    if Instant::now() >= deadline {
        return (index, skipped(&id, "deadline", tainted));
    }
    let bytes = serde_json::to_vec(&json).unwrap_or_default();
    let request = match crate::executor::parse(&bytes) {
        Ok(request) => request,
        Err((request_id, refusal)) => {
            let result = ExecResult::refusal(&request_id, &refusal);
            return (index, done(&id, result, tainted));
        }
    };
    if policy == Policy::Resolved {
        return (
            index,
            crate::batch_decide::decide(exec, &request, id, tainted).await,
        );
    }
    // `Executor::run` flags the result of a call whose input was filled.
    let result = exec.run_entered(request, entered).await;
    (index, done(&id, result, tainted))
}
