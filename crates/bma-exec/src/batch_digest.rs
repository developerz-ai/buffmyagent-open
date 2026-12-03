//! What a batch record keeps about a batch and its steps (slice 19, review round 1): the digest
//! of the batch's content, so a different batch under a known id is refused rather than resumed;
//! the `resume` token; and a step trimmed to what a resend and a fill need.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::batch_message::{BODY_NOT_KEPT, ExecBatch, MAX_FILL_BYTES, Policy, StepResult};

/// SHA-256 over the batch's steps in a canonical form: each step's id, `after`, `exec`, fills and
/// policy, keys sorted. `deadline_ms`, `stop_on_error` and `resume` are left out: a resend may
/// change them.
#[must_use]
pub fn digest(batch: &ExecBatch) -> [u8; 32] {
    let mut text = String::new();
    for step in &batch.steps {
        let fills: Vec<Value> = step
            .fills
            .iter()
            .map(|fill| serde_json::json!([fill.at, fill.from, fill.pointer]))
            .collect();
        let policy = match step.policy {
            Policy::Static => "static",
            Policy::Resolved => "resolved",
        };
        let parts = serde_json::json!([step.id, step.after, step.exec, fills, policy]);
        canonical(&parts, &mut text);
        text.push('\n');
    }
    Sha256::digest(text.as_bytes()).into()
}

/// JSON with object keys sorted, whatever order the parser kept.
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (at, key) in keys.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                if let Some(inner) = map.get(key) {
                    canonical(inner, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// What a `resume` token says: the batch and the steps left.
#[derive(Serialize, Deserialize)]
pub(crate) struct Token {
    pub b: String,
    pub s: Vec<String>,
}

/// The `resume` token of batch `id` with `pending` steps left.
#[must_use]
pub fn token(id: &str, pending: Vec<String>) -> Option<String> {
    let text = serde_json::to_vec(&Token {
        b: id.to_owned(),
        s: pending,
    })
    .ok()?;
    Some(URL_SAFE_NO_PAD.encode(text))
}

pub(crate) fn token_of(text: &str) -> Option<Token> {
    let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// A step as the record keeps it: a body or SQL result over [`MAX_FILL_BYTES`] is dropped, so a
/// record stays small, and its `meta.reason` says so: a fill from it on a resend is refused at
/// once, `fill source not kept`, never left `not_sent`. Answers the copy and its size.
#[must_use]
pub fn trimmed(step: &StepResult) -> (StepResult, usize) {
    let large = step.result.as_ref().is_some_and(|result| {
        size(&result.body).saturating_add(size(&result.sql)) > MAX_FILL_BYTES
    });
    if large {
        return without_body(step.clone());
    }
    (step.clone(), held(step))
}

/// `step` with its body and SQL result dropped and its `meta.reason` saying so, and its size.
#[must_use]
pub fn without_body(mut step: StepResult) -> (StepResult, usize) {
    if let Some(result) = step.result.as_mut() {
        result.body = None;
        result.sql = None;
        result.meta.reason = Some(BODY_NOT_KEPT.to_owned());
    }
    let bytes = held(&step);
    (step, bytes)
}

/// The bytes a kept step counts for.
fn held(step: &StepResult) -> usize {
    serde_json::to_vec(step).map_or(0, |text| text.len())
}

/// The JSON size of `value`; one that does not serialize counts as too large.
fn size<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |text| text.len())
}
