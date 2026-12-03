//! The batch record (slice 19): a batch id is its idempotency key. Sent again (with its `resume`
//! token or without), it runs only the steps that did not finish. A finished step answers its recorded result and is never run again.
//! Kept in this executor's memory until the latest `exp` of the batch's steps.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Refusal;
use bma_types::Code;
use serde::{Deserialize, Serialize};

use crate::batch_message::{Outcome, StepResult};

/// The most batches one executor remembers. Past it, expired ones go; then new ones are refused.
pub const MAX_BATCHES: usize = 10_000;

/// What a `resume` token says: the batch and the steps left.
#[derive(Serialize, Deserialize)]
struct Token {
    b: String,
    s: Vec<String>,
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

fn token_of(text: &str) -> Option<Token> {
    let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

struct Record {
    exp: u64,
    running: bool,
    done: HashMap<String, StepResult>,
}

/// The batches this executor ran.
#[derive(Default)]
pub struct BatchRecords {
    records: Mutex<HashMap<String, Record>>,
}

/// A step that finished: done, whatever its status. A skipped step or one that needs a decision
/// did not.
#[must_use]
pub fn finished(step: &StepResult) -> bool {
    step.outcome == Outcome::Done
}

impl BatchRecords {
    /// Starts batch `id`. A new id answers nothing recorded. A known one (sent again with the
    /// same idempotency key, with or without its `resume` token) answers what finished: only the
    /// rest runs.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a token that is not this batch's or names a batch not known,
    /// `X_HELPER_BUSY` while the same batch runs or when the record is full.
    pub fn begin(
        &self,
        id: &str,
        resume: Option<&str>,
        exp: u64,
        now: u64,
    ) -> Result<HashMap<String, StepResult>, Refusal> {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let token_ok = resume.is_none_or(|text| token_of(text).is_some_and(|token| token.b == id));
        if !token_ok || (resume.is_some() && !records.contains_key(id)) {
            return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("resume"));
        }
        if let Some(record) = records.get_mut(id) {
            if record.running {
                return Err(Refusal::from(Code::HelperBusy).with_cause("batch running"));
            }
            record.running = true;
            return Ok(record.done.clone());
        }
        if records.len() >= MAX_BATCHES {
            records.retain(|_, record| record.running || record.exp >= now);
            if records.len() >= MAX_BATCHES {
                return Err(Refusal::from(Code::HelperBusy).with_cause("batch record"));
            }
        }
        let record = Record {
            exp,
            running: true,
            done: HashMap::new(),
        };
        records.insert(id.to_owned(), record);
        Ok(HashMap::new())
    }

    /// Records one finished step of batch `id` as soon as it finished, so a run that is dropped
    /// halfway never runs it again.
    pub fn record(&self, id: &str, step: &StepResult) {
        if !finished(step) {
            return;
        }
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(record) = records.get_mut(id) {
            record.done.insert(step.id.clone(), step.clone());
        }
    }

    /// Ends a run that stopped before [`BatchRecords::finish`] (its caller went away): what it
    /// had not recorded runs on the next `resume`.
    pub fn abandon(&self, id: &str) {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(record) = records.get_mut(id) {
            record.running = false;
        }
    }

    /// Records the finished steps of batch `id` and ends its run.
    pub fn finish(&self, id: &str, steps: &[StepResult]) {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(record) = records.get_mut(id) {
            record.running = false;
            for step in steps.iter().filter(|step| finished(step)) {
                record.done.insert(step.id.clone(), step.clone());
            }
        }
    }
}
