//! `exec.batch` (slice 19): up to 20 steps for one executor, in one call, with the results of
//! earlier steps filled into later ones by JSON pointer. The app sends a batch only when every
//! step targets the same executor; with mixed targets it runs the graph itself.
//!
//! Request `{ v, id, org, project, steps: [{ id, after, exec, fills, policy }], stop_on_error,
//! deadline_ms, resume }`; result per step: an `ExecResult`, `skipped` or `needs_decision`.

use bma_types::{Code, OrgId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::message::ExecRequest;
use crate::result::{ExecResult, ResultMeta, Status};
use crate::schema::{RequestUlid, Uuid, code_schema};

/// The most steps in one batch.
pub const MAX_STEPS: usize = 20;
/// The largest value one fill carries, serialized.
pub const MAX_FILL_BYTES: usize = 64 * 1024;
/// `meta.reason` of a recorded result whose body or SQL result was too large to keep.
pub const BODY_NOT_KEPT: &str = "body_not_kept";
/// The batch's deadline when it names none, and the most it may name.
pub const DEFAULT_DEADLINE_MS: u64 = 25_000;
/// The longest deadline a batch may name.
pub const MAX_DEADLINE_MS: u64 = 120_000;

/// `exec.batch`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecBatch {
    /// Always `1`.
    pub v: u64,
    /// A ULID: the batch's idempotency key. Sent again, the batch runs only the steps that did
    /// not finish; finished ones answer their recorded result.
    #[schemars(with = "RequestUlid")]
    pub id: String,
    /// The org; every step's `exec.org` equals it.
    #[schemars(with = "Uuid")]
    pub org: OrgId,
    /// The project's UUID; every step's `exec.project.id` equals it.
    #[schemars(with = "Uuid")]
    pub project: String,
    /// 1 to 20 steps.
    #[schemars(length(min = 1, max = 20))]
    pub steps: Vec<Step>,
    /// A failed or refused step cancels every step not started yet.
    #[serde(default)]
    pub stop_on_error: bool,
    /// The batch's one deadline: a step not started by then is `skipped` with
    /// `meta.reason = "deadline"`. Default 25 s, at most 120 s.
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    /// The `resume` token of an earlier answer for this `id`, checked to name this batch.
    #[serde(default)]
    pub resume: Option<String>,
}

/// One step.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// 1 to 64 characters of `a-z`, `0-9`, `_`, `-`; unique in the batch.
    #[schemars(regex(pattern = r"^[a-z0-9_-]{1,64}$"))]
    pub id: String,
    /// Steps that must finish `ok` first.
    #[serde(default)]
    pub after: Vec<String>,
    /// The call, a whole `ExecRequest`. Fills write into its `request` only.
    #[schemars(with = "ExecRequest")]
    pub exec: Value,
    /// Values from earlier steps, written into `exec` before it is parsed.
    #[serde(default)]
    pub fills: Vec<Fill>,
    /// `static`: the app's decision does not depend on filled values, the step runs after the
    /// local gate. `resolved`: the step answers `needs_decision` with its resolved facts.
    #[serde(default)]
    pub policy: Policy,
}

/// One fill.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Fill {
    /// A JSON pointer into `exec`, under `/request/` only: `/request/url/path/<n>`,
    /// `/request/url/query/<name>`, `/request/headers/<n>/1`, `/request/body[/<pointer>]`,
    /// `/request/params/<n>/v` (SQL). Anything else is refused at parse.
    pub at: String,
    /// The step whose result the value comes from; it must be in `after`.
    pub from: String,
    /// A JSON pointer into that step's inline body (or its SQL result).
    pub pointer: String,
}

/// How the app's policy relates to the filled values (106 computes it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// The decision does not depend on filled values.
    #[default]
    Static,
    /// It does: answer the resolved facts and send nothing.
    Resolved,
}

/// How one step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It ran (or ran before: `meta.reason = "recorded"`): `result` holds its answer.
    Done,
    /// It did not run: `meta.reason` says why.
    Skipped,
    /// Its policy is `resolved`: `decision` holds the facts; nothing was sent.
    NeedsDecision,
}

/// The resolved facts of a `needs_decision` step: never a body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// The method (`http`), or null.
    pub method: Option<String>,
    /// The host the call would reach.
    pub host: String,
    /// The path (`http`), or null.
    pub path: Option<String>,
    /// The SQL class (`sql`), or null.
    pub sql_class: Option<String>,
    /// The statement takes something away, by its text or by what its `removes` allows (`sql`): the
    /// gate takes it as `destructive`, whatever its class.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removes: bool,
    /// Hex SHA-256 of the canonical request: what an approval binds.
    pub request_hash: String,
}

/// One step's answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StepResult {
    /// The step's id.
    pub id: String,
    /// How it ended.
    pub outcome: Outcome,
    /// Its `ExecResult` when `done`, or its refusal before it was sent.
    pub result: Option<ExecResult>,
    /// The facts when `needs_decision`.
    pub decision: Option<Decision>,
    /// `reason` when `skipped` or recorded.
    #[serde(default, skip_serializing_if = "ResultMeta::is_empty")]
    pub meta: ResultMeta,
    /// It or a step it depends on took a filled value: its input is untrusted.
    pub session_tainted: bool,
}

/// What `exec.batch` answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchResult {
    /// `1`.
    pub v: u64,
    /// The batch's `id`, or empty when it could not be read.
    pub id: String,
    /// `ok` once the batch was admitted (each step says how it went), else the refusal's.
    pub status: Status,
    /// The batch's refusal code, null when admitted.
    #[schemars(schema_with = "nullable_code")]
    pub code: Option<Code>,
    /// Short text in domain terms.
    pub cause: Option<String>,
    /// One per step, in the request's order.
    pub steps: Vec<StepResult>,
    /// Sent back with the same `id`, runs only the steps not finished. Null when all finished.
    pub resume: Option<String>,
}

fn nullable_code(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let code = code_schema(generator);
    schemars::json_schema!({ "anyOf": [code, { "type": "null" }] })
}
