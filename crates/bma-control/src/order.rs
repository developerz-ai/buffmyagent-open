//! The `kill` body, read strictly. No signature is needed: stopping can only deny.
//!
//! ```json
//! { "scope": "all" | { "project": "<uuid>" } | { "run": "<id>" },
//!   "pause": "<id>" | null, "reason": "<text>" | null, "by": "<id>" | null }
//! { "runs": ["<id>", …], "pause": …, "reason": …, "by": … }
//! ```
//!
//! | Field | Rule |
//! |---|---|
//! | `scope` or `runs` | exactly one; `runs` holds 1 to [`MAX_RUNS`] ids, each answered on its own |
//! | ids (`project`, `run`, `runs`, `pause`, `by`) | 1 to 64 of `A-Z a-z 0-9 - _` |
//! | `reason` | at most 200 bytes; kept for the answer only, never logged (it is free text) |
//!
//! Anything else is `X_HELPER_UNSUPPORTED` and nothing is stopped; more than [`MAX_RUNS`] runs is
//! `X_HELPER_RUN_LIMIT` with `meta.max`, before anything starts.

use bma_broker::Refusal;
use bma_capability::{Json, KillScope};
use bma_types::Code;
use serde::Deserialize;
use serde_json::Value;

/// The most runs one `kill` names.
pub const MAX_RUNS: usize = 100;
/// The longest `reason`.
pub const MAX_REASON: usize = 200;

/// What to stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// One scope, answered as one.
    Scope(KillScope),
    /// These runs, each answered on its own.
    Runs(Vec<String>),
}

/// A checked `kill`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// What to stop.
    pub target: Target,
    /// The pause to store, when the kill also pauses.
    pub pause: Option<String>,
    /// Why, as the person typed it. Never logged.
    pub reason: Option<String>,
    /// Who asked, by id.
    pub by: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ScopeBody {
    Word(String),
    Project { project: String },
    Run { run: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(default)]
    scope: Option<ScopeBody>,
    #[serde(default)]
    runs: Option<Vec<String>>,
    #[serde(default)]
    pause: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    by: Option<String>,
}

/// An id the order accepts.
#[must_use]
pub fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unsupported() -> Refusal {
    Refusal::from(Code::HelperUnsupported)
}

fn id(text: String) -> Result<String, Refusal> {
    if is_id(&text) {
        Ok(text)
    } else {
        Err(unsupported())
    }
}

impl Order {
    /// Reads a `kill` body.
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED` for a body outside the rules (nothing of it is echoed);
    /// `X_HELPER_RUN_LIMIT` with `meta.max` for more than [`MAX_RUNS`] runs.
    pub fn parse(body: Json) -> Result<Self, Refusal> {
        let body: Body = serde_json::from_value(Value::Object(body)).map_err(|_| unsupported())?;
        let target = match (body.scope, body.runs) {
            (Some(ScopeBody::Word(word)), None) if word == "all" => Target::Scope(KillScope::All),
            (Some(ScopeBody::Project { project }), None) => {
                Target::Scope(KillScope::Project(id(project)?))
            }
            (Some(ScopeBody::Run { run }), None) => Target::Scope(KillScope::Runs(vec![id(run)?])),
            (None, Some(runs)) if runs.len() > MAX_RUNS => {
                return Err(Refusal::from(Code::HelperRunLimit).with_meta("max", "100"));
            }
            (None, Some(runs)) if !runs.is_empty() => {
                let mut ids = runs.into_iter().map(id).collect::<Result<Vec<_>, _>>()?;
                let mut seen = std::collections::HashSet::new();
                ids.retain(|run| seen.insert(run.clone()));
                Target::Runs(ids)
            }
            _ => return Err(unsupported()),
        };
        let reason = match body.reason {
            Some(reason) if reason.len() > MAX_REASON => return Err(unsupported()),
            reason => reason,
        };
        Ok(Self {
            target,
            pause: body.pause.map(id).transpose()?,
            reason,
            by: body.by.map(id).transpose()?,
        })
    }

    /// The scope word for the log line and the answer.
    #[must_use]
    pub fn scope_word(&self) -> &'static str {
        match &self.target {
            Target::Scope(KillScope::All) => "all",
            Target::Scope(KillScope::Project(_)) => "project",
            Target::Scope(KillScope::Runs(_)) | Target::Runs(_) => "runs",
        }
    }
}
