//! `exec.batch` (slice 19): parse, plan, then run ([`crate::batch_run`]). Everything a batch can
//! be refused for is refused here, before any step runs: the shape, the step graph (unknown or
//! cyclic `after`), a step of another org or project, and every fill that points anywhere but a
//! step's `request` or takes its value from a step it does not wait for.

use bma_broker::Refusal;
use bma_types::Code;
use serde::Deserialize;
use serde_json::Value;

use crate::batch_message::{
    BatchResult, DEFAULT_DEADLINE_MS, ExecBatch, MAX_DEADLINE_MS, MAX_STEPS,
};
use crate::check::{is_ulid, is_uuid};
use crate::executor::Executor;
use crate::message::{Kind, VERSION};
use crate::pointer::{Target, parse_at};
use crate::result::Status;

/// One fill, parsed.
pub(crate) struct PlannedFill {
    pub target: Target,
    /// The index of the step it reads.
    pub from: usize,
    pub pointer: String,
}

/// One step, parsed.
pub(crate) struct Planned {
    /// Indexes of the steps it waits for.
    pub after: Vec<usize>,
    pub fills: Vec<PlannedFill>,
}

/// The batch's steps in an order where every step comes after the ones it waits for.
pub(crate) struct Plan {
    pub steps: Vec<Planned>,
    pub order: Vec<usize>,
    pub deadline_ms: u64,
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// The answer to a batch refused before any step ran.
#[must_use]
pub fn refused(id: &str, refusal: &Refusal) -> BatchResult {
    BatchResult {
        v: VERSION,
        id: id.to_owned(),
        status: Status::of(refusal.code),
        code: Some(refusal.code),
        cause: refusal.cause.clone(),
        steps: Vec::new(),
        resume: None,
    }
}

#[derive(Deserialize)]
struct Peek {
    v: Option<Value>,
    id: Option<Value>,
}

/// Strict parse. A `v` other than 1 is `X_HELPER_UNSUPPORTED`, anything else that does not parse
/// `X_BROKER_REQUEST_INVALID`.
///
/// # Errors
///
/// The id when it could be read, and the refusal.
pub fn parse(bytes: &[u8]) -> Result<ExecBatch, (String, Refusal)> {
    let peek: Peek =
        serde_json::from_slice(bytes).map_err(|_| (String::new(), invalid("syntax")))?;
    let id = match peek.id {
        Some(Value::String(id)) if is_ulid(&id) => id,
        _ => String::new(),
    };
    if peek.v != Some(Value::from(VERSION)) {
        return Err((id, Refusal::from(Code::HelperUnsupported)));
    }
    serde_json::from_slice(bytes).map_err(|error| {
        let cause = if error.is_data() { "shape" } else { "syntax" };
        (id, invalid(cause))
    })
}

/// Parses `bytes` and runs the batch.
pub async fn run_json(exec: &Executor, bytes: &[u8]) -> BatchResult {
    match parse(bytes) {
        Ok(batch) => run(exec, batch).await,
        Err((id, refusal)) => refused(&id, &refusal),
    }
}

/// Runs a parsed batch.
pub async fn run(exec: &Executor, batch: ExecBatch) -> BatchResult {
    let plan = match plan(&batch) {
        Ok(plan) => plan,
        Err(refusal) => return refused(&batch.id, &refusal),
    };
    crate::batch_run::run(exec, &batch, &plan).await
}

fn is_step_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Checks the whole batch and orders its steps.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with the first problem's cause.
pub(crate) fn plan(batch: &ExecBatch) -> Result<Plan, Refusal> {
    if !is_ulid(&batch.id) || !is_uuid(&batch.project) {
        return Err(invalid("batch"));
    }
    if batch.steps.is_empty() || batch.steps.len() > MAX_STEPS {
        return Err(invalid("steps"));
    }
    let deadline_ms = batch.deadline_ms.unwrap_or(DEFAULT_DEADLINE_MS);
    if deadline_ms == 0 || deadline_ms > MAX_DEADLINE_MS {
        return Err(invalid("deadline_ms"));
    }
    let ids: Vec<&str> = batch.steps.iter().map(|step| step.id.as_str()).collect();
    let find = |id: &str| ids.iter().position(|known| *known == id);
    let mut steps = Vec::with_capacity(ids.len());
    for (at, step) in batch.steps.iter().enumerate() {
        if !is_step_id(&step.id) || find(&step.id) != Some(at) {
            return Err(invalid("step id"));
        }
        let org = batch.org.to_string();
        if step.exec.get("org").and_then(Value::as_str) != Some(org.as_str())
            || step.exec.pointer("/project/id").and_then(Value::as_str) != Some(&batch.project)
        {
            return Err(invalid("step org or project"));
        }
        let kind: Kind = step
            .exec
            .pointer("/connection/kind")
            .cloned()
            .and_then(|kind| serde_json::from_value(kind).ok())
            .ok_or_else(|| invalid("step kind"))?;
        let mut after = Vec::new();
        for id in &step.after {
            let index = find(id)
                .filter(|index| *index != at)
                .ok_or_else(|| invalid("after"))?;
            if !after.contains(&index) {
                after.push(index);
            }
        }
        let mut fills = Vec::new();
        for fill in &step.fills {
            let from = find(&fill.from)
                .filter(|from| after.contains(from))
                .ok_or_else(|| invalid("fill from"))?;
            if !(fill.pointer.is_empty() || fill.pointer.starts_with('/')) {
                return Err(invalid("fill pointer"));
            }
            let target = parse_at(&fill.at, kind, &step.exec)?;
            fills.push(PlannedFill {
                target,
                from,
                pointer: fill.pointer.clone(),
            });
        }
        steps.push(Planned { after, fills });
    }
    let order = topological(&steps).ok_or_else(|| invalid("after cycle"))?;
    Ok(Plan {
        steps,
        order,
        deadline_ms,
    })
}

/// Kahn's order, or `None` for a cycle.
fn topological(steps: &[Planned]) -> Option<Vec<usize>> {
    let mut waiting: Vec<usize> = steps.iter().map(|step| step.after.len()).collect();
    let mut ready: Vec<usize> = (0..steps.len()).filter(|i| waiting[*i] == 0).collect();
    let mut order = Vec::with_capacity(steps.len());
    while let Some(next) = ready.pop() {
        order.push(next);
        for (index, step) in steps.iter().enumerate() {
            if step.after.contains(&next) {
                waiting[index] -= 1;
                if waiting[index] == 0 {
                    ready.push(index);
                }
            }
        }
    }
    (order.len() == steps.len()).then_some(order)
}
