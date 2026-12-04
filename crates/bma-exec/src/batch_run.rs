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
use bma_types::Code;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::Value;
use tokio::time::{Duration, Instant};

use crate::batch::Plan;
use crate::batch_message::{BatchResult, ExecBatch, Outcome, StepResult};
use crate::batch_record::{NOT_SENT, RecordKey, digest, finished, token};
use crate::batch_step::{Job, one};
use crate::executor::Executor;
use crate::message::{ExecRequest, VERSION};
use crate::pointer::{NOT_KEPT, apply, source};
use crate::result::{ExecResult, ResultMeta, Status};
use crate::work::Entered;

/// Runs `batch` as `plan` orders it.
pub(crate) async fn run(exec: &Executor, batch: &ExecBatch, plan: &Plan) -> BatchResult {
    let exp = batch
        .steps
        .iter()
        .filter_map(|step| step.exec.get("exp").and_then(Value::as_u64))
        .max()
        .unwrap_or(0);
    let records = &exec.pools.batches;
    let key = RecordKey {
        org: batch.org,
        project: batch.project.clone(),
        id: batch.id.clone(),
    };
    let begun = records.begin(
        &key,
        digest(batch),
        batch.resume.as_deref(),
        exp,
        exec.now(),
    );
    let recorded = match begun {
        Ok(recorded) => recorded,
        Err(refusal) => return crate::batch::refused(&batch.id, &refusal),
    };
    let mut running_guard = Running {
        records,
        key: &key,
        done: false,
    };
    // Every step to run is registered work from now on, waiting or running: `cancel` and a
    // drain's hard stop reach it before it is sent (review round 1, S3).
    let mut entered: Vec<Option<Entered>> = batch
        .steps
        .iter()
        .map(|step| {
            if recorded.contains_key(&step.id) {
                return None;
            }
            let request: ExecRequest = serde_json::from_value(step.exec.clone()).ok()?;
            Some(exec.pools.works.enter(crate::work::facts(&request)))
        })
        .collect();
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
                            entered[index].take(),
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
                    // A source the record did not keep never comes back: answered, not pending.
                    Err(refusal) if refusal.cause.as_deref() == Some(NOT_KEPT) => {
                        Some(done(&step.id, ExecResult::refusal("", &refusal), tainted))
                    }
                    Err(refusal) => Some(refused(&step.id, &refusal, tainted)),
                }
            };
            if let Some(outcome) = outcome {
                started[index] = true;
                entered[index] = None;
                stop |= batch.stop_on_error && failed(&outcome);
                records.record(&key, &outcome);
                slots[index] = Some(outcome);
            }
        }
        let Some((index, outcome)) = running.next().await else {
            break;
        };
        stop |= batch.stop_on_error && failed(&outcome);
        records.record(&key, &outcome);
        slots[index] = Some(outcome);
    }
    let steps: Vec<StepResult> = slots
        .into_iter()
        .zip(&batch.steps)
        .map(|(slot, step)| slot.unwrap_or_else(|| skipped(&step.id, "dependency", false)))
        .collect();
    records.finish(&key, &steps);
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
    key: &'a RecordKey,
    done: bool,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.records.abandon(self.key);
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

pub(crate) fn skipped(id: &str, reason: &str, tainted: bool) -> StepResult {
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

/// A step that ran, or was refused. A full pool or lane or an open breaker sent nothing (the
/// executor drops those claims once anything was sent): the step is `not_sent`, so a resend runs
/// it again (review round 1, M3).
pub(crate) fn done(id: &str, result: ExecResult, tainted: bool) -> StepResult {
    let not_sent = result.meta.pool || result.meta.breaker;
    StepResult {
        id: id.to_owned(),
        outcome: Outcome::Done,
        result: Some(result),
        decision: None,
        meta: ResultMeta {
            reason: not_sent.then(|| NOT_SENT.to_owned()),
            ..ResultMeta::default()
        },
        session_tainted: tainted,
    }
}

/// A step refused by the batch before anything was sent (a fill that could not be taken, no
/// worker in time, a cancel while it waited): `not_sent`.
pub(crate) fn refused(id: &str, refusal: &Refusal, tainted: bool) -> StepResult {
    let mut step = done(id, ExecResult::refusal("", refusal), tainted);
    step.meta.reason = Some(NOT_SENT.to_owned());
    step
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
