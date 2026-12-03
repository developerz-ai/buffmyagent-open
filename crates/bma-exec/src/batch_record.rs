//! The batch record (slice 19): a batch id runs once, and a `resume` of it runs only the steps
//! that did not finish. A finished step answers its recorded result and is never run again.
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
    /// Starts batch `id`. A new id answers nothing recorded; a resume answers what finished.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_REPLAYED` for a known id without `resume`, `X_BROKER_REQUEST_INVALID`
    /// for a token that is not this batch's or a batch not known, `X_HELPER_BUSY` while the same
    /// batch runs or when the record is full.
    pub fn begin(
        &self,
        id: &str,
        resume: Option<&str>,
        exp: u64,
        now: u64,
    ) -> Result<HashMap<String, StepResult>, Refusal> {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(text) = resume {
            let token = token_of(text).filter(|token| token.b == id);
            let record = records.get_mut(id).filter(|_| token.is_some());
            let Some(record) = record else {
                return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("resume"));
            };
            if record.running {
                return Err(Refusal::from(Code::HelperBusy).with_cause("batch running"));
            }
            record.running = true;
            return Ok(record.done.clone());
        }
        if records.contains_key(id) {
            return Err(Code::BrokerRequestReplayed.into());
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
