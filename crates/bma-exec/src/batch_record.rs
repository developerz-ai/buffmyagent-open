//! The batch record (slice 19). A batch is recorded under its org, its project and its id, bound
//! to the digest of its content: sent again, the same batch runs only the steps that did not
//! finish, and a finished step answers its recorded result and never runs twice. Another org or
//! project with the same id has a record of its own; a different batch under a known id is
//! refused.
//!
//! Bounded (review round 1): at most [`RecordLimits::max_batches`] records and
//! [`RecordLimits::max_bytes`], one org a tenth of each, each record kept at most
//! [`RecordLimits::retain_secs`]. Room is made by closing the oldest idle record (of the org at
//! its share, else of any org); a running one is never closed, so only a full house of running
//! batches answers `X_HELPER_BUSY`.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use bma_broker::Refusal;
use bma_types::{Code, OrgId};

use crate::batch_digest::token_of;
pub use crate::batch_digest::{digest, token, trimmed, without_body};
use crate::batch_message::{Outcome, StepResult};

/// The `meta.reason` of a step refused before anything was sent: it did not finish, so a resend
/// runs it again.
pub const NOT_SENT: &str = "not_sent";

/// Whose batch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecordKey {
    /// The org.
    pub org: OrgId,
    /// The project's UUID.
    pub project: String,
    /// The batch id.
    pub id: String,
}

/// The record's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordLimits {
    /// Records in the process.
    pub max_batches: usize,
    /// Bytes of recorded steps in the process.
    pub max_bytes: usize,
    /// The longest a record is kept, whatever `exp` its steps carry.
    pub retain_secs: u64,
}

impl Default for RecordLimits {
    fn default() -> Self {
        Self {
            max_batches: 10_000,
            max_bytes: 64 << 20,
            retain_secs: 15 * 60,
        }
    }
}

impl RecordLimits {
    fn org_batches(&self) -> usize {
        (self.max_batches / 10).max(1)
    }

    fn org_bytes(&self) -> usize {
        (self.max_bytes / 10).max(1)
    }
}

struct Record {
    digest: [u8; 32],
    exp: u64,
    running: bool,
    /// When it was last begun or finished, in record order: the oldest idle one goes first.
    touched: u64,
    bytes: usize,
    done: HashMap<String, StepResult>,
}

#[derive(Default)]
struct State {
    records: HashMap<RecordKey, Record>,
    clock: u64,
}

/// The batches this executor ran.
#[derive(Default)]
pub struct BatchRecords {
    limits: RecordLimits,
    state: Mutex<State>,
}

/// A step that finished: done, whatever its status, unless it was refused before anything was
/// sent. A skipped step or one that needs a decision did not finish either.
#[must_use]
pub fn finished(step: &StepResult) -> bool {
    step.outcome == Outcome::Done && step.meta.reason.as_deref() != Some(NOT_SENT)
}

fn busy(cause: &'static str) -> Refusal {
    Refusal::from(Code::HelperBusy).with_cause(cause)
}

impl BatchRecords {
    /// An empty record within `limits`.
    #[must_use]
    pub fn new(limits: RecordLimits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    /// Starts batch `key` whose content is `digest`. A new batch answers nothing recorded; the
    /// same batch sent again (with its `resume` token or without) answers what finished.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` (cause `resume`) for another batch under a known id, a token
    /// that is not this batch's, or a token for a batch not recorded; `X_HELPER_BUSY` while the
    /// same batch runs, or when only running batches hold the room.
    pub fn begin(
        &self,
        key: &RecordKey,
        digest: [u8; 32],
        resume: Option<&str>,
        exp: u64,
        now: u64,
    ) -> Result<HashMap<String, StepResult>, Refusal> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clock += 1;
        let clock = state.clock;
        state
            .records
            .retain(|_, record| record.running || record.exp >= now);
        let invalid = || Refusal::from(Code::BrokerRequestInvalid).with_cause("resume");
        let token_ok = resume.is_none_or(|text| token_of(text).is_some_and(|t| t.b == key.id));
        let known = state.records.get_mut(key);
        if !token_ok || (resume.is_some() && known.is_none()) {
            return Err(invalid());
        }
        if let Some(record) = known {
            if record.digest != digest {
                return Err(invalid());
            }
            if record.running {
                return Err(busy("batch running"));
            }
            record.running = true;
            record.touched = clock;
            return Ok(record.done.clone());
        }
        if !self.room(&mut state, key.org, 1, 1) {
            return Err(busy("batch record"));
        }
        let record = Record {
            digest,
            exp: exp.min(now.saturating_add(self.limits.retain_secs)),
            running: true,
            touched: clock,
            bytes: 0,
            done: HashMap::new(),
        };
        state.records.insert(key.clone(), record);
        Ok(HashMap::new())
    }

    /// Room for `records` more records and `bytes` more bytes of `org`: under its share, then
    /// under the process's bounds, closing the oldest idle records. False when only running
    /// records hold the room.
    fn room(&self, state: &mut State, org: OrgId, records: usize, bytes: usize) -> bool {
        let limits = &self.limits;
        let bounds = [
            (Some(org), limits.org_batches(), limits.org_bytes()),
            (None, limits.max_batches, limits.max_bytes),
        ];
        bounds.into_iter().all(|(of, max_count, max_bytes)| {
            loop {
                let (count, held) = usage(state, of);
                if count + records <= max_count && held.saturating_add(bytes) <= max_bytes {
                    break true;
                }
                if !evict_oldest(state, of) {
                    break false;
                }
            }
        })
    }

    /// Records one finished step of batch `key` as soon as it finished, so a run that is dropped
    /// halfway never runs it again. Kept trimmed ([`trimmed`]), and the byte caps hold as the
    /// record grows (review round 2, R2-8): when closing idle records does not make room, the
    /// step is kept without its body ([`without_body`]).
    pub fn record(&self, key: &RecordKey, step: &StepResult) {
        if !finished(step) {
            return;
        }
        let (mut kept, mut bytes) = trimmed(step);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(record) = state.records.get(key) else {
            return;
        };
        let old = record.done.get(&step.id).map_or(0, |old| trimmed(old).1);
        if !self.room(&mut state, key.org, 0, bytes.saturating_sub(old)) {
            (kept, bytes) = without_body(kept);
        }
        if let Some(record) = state.records.get_mut(key) {
            record.bytes = record.bytes.saturating_sub(old).saturating_add(bytes);
            record.done.insert(step.id.clone(), kept);
        }
    }

    /// Ends a run that stopped before [`BatchRecords::finish`] (its caller went away): what it
    /// had not recorded runs on the next resend.
    pub fn abandon(&self, key: &RecordKey) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clock += 1;
        let clock = state.clock;
        if let Some(record) = state.records.get_mut(key) {
            record.running = false;
            record.touched = clock;
        }
    }

    /// Records the finished steps of batch `key` and ends its run.
    pub fn finish(&self, key: &RecordKey, steps: &[StepResult]) {
        for step in steps {
            self.record(key, step);
        }
        self.abandon(key);
    }

    /// Records held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .records
            .len()
    }

    /// True when no record is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes of recorded steps held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        usage(&state, None).1
    }

    /// Records held for `org`.
    #[must_use]
    pub fn of_org(&self, org: OrgId) -> usize {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        usage(&state, Some(org)).0
    }
}

/// Records and bytes, of `org` or of everyone.
fn usage(state: &State, org: Option<OrgId>) -> (usize, usize) {
    state
        .records
        .iter()
        .filter(|(key, _)| org.is_none_or(|org| key.org == org))
        .fold((0, 0), |(count, bytes), (_, record)| {
            (count + 1, bytes.saturating_add(record.bytes))
        })
}

/// Closes the idle record touched longest ago, of `org` or of anyone. False when none is idle.
fn evict_oldest(state: &mut State, org: Option<OrgId>) -> bool {
    let oldest = state
        .records
        .iter()
        .filter(|(key, record)| !record.running && org.is_none_or(|org| key.org == org))
        .min_by_key(|(_, record)| record.touched)
        .map(|(key, _)| key.clone());
    oldest.is_some_and(|key| state.records.remove(&key).is_some())
}
