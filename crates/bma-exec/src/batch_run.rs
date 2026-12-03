//! Running a planned batch. A step starts once every step it waits for finished `ok`; steps
//! with nothing between them run in parallel, each taking a batch worker ([`crate::lanes::Fair`])
//! and then, inside `Executor::run`, a place in its connection's lane of 5.
//!
//! - A step after a failed, refused or skipped step is `skipped` (`dependency`); independent
//!   steps finish. `stop_on_error` starts nothing after the first failure (`stop_on_error`).
//!   Nothing is rolled back.
//! - Past the batch's deadline nothing new starts (`deadline`); started steps finish.
//! - A filled step runs with `tainted_input` and `session_tainted`, and so do its dependents.
//! - A `resolved` step answers `needs_decision` with its facts and sends nothing.

use bma_broker::Refusal;
use bma_types::{Code, OrgId};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::Value;
use tokio::time::{Duration, Instant};

use crate::batch::Plan;
use crate::batch_message::{BatchResult, ExecBatch, Outcome, Policy, StepResult};
use crate::batch_record::{finished, token};
use crate::executor::Executor;
use crate::message::VERSION;
use crate::pointer::{apply, source};
use crate::result::{ExecResult, ResultMeta, Status};

/// Runs `batch` as `plan` orders it.
pub(crate) async fn run(exec: &Executor, batch: &ExecBatch, plan: &Plan) -> BatchResult {
    let exp = batch
        .steps
        .iter()
        .filter_map(|step| step.exec.get("exp").and_then(Value::as_u64))
        .max()
        .unwrap_or(0);
    let records = &exec.pools.batches;
    let recorded = match records.begin(&batch.id, batch.resume.as_deref(), exp, exec.now()) {
        Ok(recorded) => recorded,
        Err(refusal) => return crate::batch::refused(&batch.id, &refusal),
    };
    let mut running_guard = Running {
        records,
        id: &batch.id,
        done: false,
    };
    let deadline = Instant::now() + Duration::from_millis(plan.deadline_ms);
    let mut slots: Vec<Option<StepResult>> = vec![None; plan.steps.len()];
    let mut started = vec![false; plan.steps.len()];
    let mut running = FuturesUnordered::new();
    let mut stop = false;
    loop {
        for &index in &plan.order {
            if started[index] {
                continue;
            }
            let step = &batch.steps[index];
            let planned = &plan.steps[index];
            let tainted = planned.after.iter().any(|dep| {
                slots[*dep]
                    .as_ref()
                    .is_some_and(|done| done.session_tainted)
            });
            let skip = |reason: &str| skipped(&step.id, reason, tainted);
            let outcome = if let Some(done) = recorded.get(&step.id) {
                let mut done = done.clone();
                done.meta.reason = Some("recorded".into());
                Some(done)
            } else if planned
                .after
                .iter()
                .any(|dep| slots[*dep].as_ref().is_some_and(|s| !ok(s)))
            {
                Some(skip("dependency"))
            } else if !planned.after.iter().all(|dep| slots[*dep].is_some()) {
                continue;
            } else if stop {
                Some(skip("stop_on_error"))
            } else if Instant::now() >= deadline {
                Some(skip("deadline"))
            } else {
                match filled(batch, plan, index, &slots) {
                    Ok(json) => {
                        started[index] = true;
                        running.push(one(
                            exec,
                            Job {
                                index,
                                id: step.id.clone(),
                                org: batch.org,
                                json,
                                policy: step.policy,
                                filled: !planned.fills.is_empty(),
                                tainted,
                                deadline,
                            },
                        ));
                        None
                    }
                    Err(refusal) => Some(refused(&step.id, &refusal, tainted)),
                }
            };
            if let Some(outcome) = outcome {
                started[index] = true;
                stop |= batch.stop_on_error && failed(&outcome);
                records.record(&batch.id, &outcome);
                slots[index] = Some(outcome);
            }
        }
        let Some((index, outcome)) = running.next().await else {
            break;
        };
        stop |= batch.stop_on_error && failed(&outcome);
        records.record(&batch.id, &outcome);
        slots[index] = Some(outcome);
    }
    let steps: Vec<StepResult> = slots
        .into_iter()
        .zip(&batch.steps)
        .map(|(slot, step)| slot.unwrap_or_else(|| skipped(&step.id, "dependency", false)))
        .collect();
    records.finish(&batch.id, &steps);
    running_guard.done = true;
    let pending: Vec<String> = steps
        .iter()
        .filter(|step| !finished(step))
        .map(|step| step.id.clone())
        .collect();
    let resume = if pending.is_empty() {
        None
    } else {
        token(&batch.id, pending)
    };
    BatchResult {
        v: VERSION,
        id: batch.id.clone(),
        status: Status::Ok,
        code: None,
        cause: None,
        steps,
        resume,
    }
}

/// Ends the record's run if the batch's future is dropped before it finished.
struct Running<'a> {
    records: &'a crate::batch_record::BatchRecords,
    id: &'a str,
    done: bool,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.records.abandon(self.id);
        }
    }
}

/// Ran, or was refused, and did not end `ok`: what `stop_on_error` stops on. A step that needs a
/// decision or was skipped did not fail.
fn failed(step: &StepResult) -> bool {
    step.outcome == Outcome::Done && !ok(step)
}

/// Done with an `ok` result.
fn ok(step: &StepResult) -> bool {
    step.outcome == Outcome::Done
        && step
            .result
            .as_ref()
            .is_some_and(|result| result.status == Status::Ok)
}

fn skipped(id: &str, reason: &str, tainted: bool) -> StepResult {
    StepResult {
        id: id.to_owned(),
        outcome: Outcome::Skipped,
        result: None,
        decision: None,
        meta: ResultMeta {
            reason: Some(reason.to_owned()),
            ..ResultMeta::default()
        },
        session_tainted: tainted,
    }
}

pub(crate) fn done(id: &str, result: ExecResult, tainted: bool) -> StepResult {
    StepResult {
        id: id.to_owned(),
        outcome: Outcome::Done,
        result: Some(result),
        decision: None,
        meta: ResultMeta::default(),
        session_tainted: tainted,
    }
}

/// A step refused before it was sent (a fill that could not be taken): done, refused.
pub(crate) fn refused(id: &str, refusal: &Refusal, tainted: bool) -> StepResult {
    done(id, ExecResult::refusal("", refusal), tainted)
}

/// Step `index`'s `exec` with its fills written in and its taint set.
fn filled(
    batch: &ExecBatch,
    plan: &Plan,
    index: usize,
    slots: &[Option<StepResult>],
) -> Result<Value, Refusal> {
    let mut json = batch.steps[index].exec.clone();
    let planned = &plan.steps[index];
    for fill in &planned.fills {
        let from = slots[fill.from]
            .as_ref()
            .and_then(|step| step.result.as_ref())
            .ok_or_else(|| Refusal::from(Code::BrokerRequestInvalid).with_cause("fill source"))?;
        let value = source(from, &fill.pointer)?;
        apply(&mut json, &fill.target, &value)?;
    }
    Ok(json)
}

/// One step ready to start.
struct Job {
    index: usize,
    id: String,
    org: OrgId,
    json: Value,
    policy: Policy,
    filled: bool,
    tainted: bool,
    deadline: Instant,
}

/// One step: a worker's turn, then the call or its decision.
async fn one(exec: &Executor, job: Job) -> (usize, StepResult) {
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
    let _turn = match exec.pools.fair.turn(org).await {
        Ok(turn) => turn,
        Err(refusal) => return (index, refused(&id, &refusal, tainted)),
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
    let result = exec.run(request).await;
    (index, done(&id, result, tainted))
}
