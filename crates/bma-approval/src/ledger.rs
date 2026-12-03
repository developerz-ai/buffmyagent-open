//! Single use. A proof releases one request, once: its request nonce, the `ExecRequest.id` and a
//! task scope's uses are written to a ledger after the approvers are counted and before the
//! request is sent. The check reads the ledger through this trait, so the core stays free of I/O;
//! [`crate::consumed::Consumed`] is the file that survives a restart.

use crate::reason::Refusal;

/// The tolerance on every `exp`, in seconds. A record is kept until `exp` plus this.
pub const CLOCK_SKEW: u64 = 120;

/// A task scope's use of one of its `maxUses`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskUse {
    /// The ledger key of the statement.
    pub key: String,
    /// `maxUses`.
    pub max_uses: u32,
    /// Keep the counter until this Unix second.
    pub until: u64,
}

/// What one released request consumes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Consumption {
    /// Keys that may never be seen again: `nonce:<request nonce>` and `id:<ExecRequest.id>`.
    pub once: Vec<String>,
    /// Keep them until this Unix second.
    pub until: u64,
    /// The task scope's use, for `kind: "task"`.
    pub task: Option<TaskUse>,
}

impl Consumption {
    /// The ledger key of a request nonce.
    #[must_use]
    pub fn nonce_key(nonce: &str) -> String {
        format!("nonce:{nonce}")
    }

    /// The ledger key of an `ExecRequest.id`.
    #[must_use]
    pub fn id_key(id: &str) -> String {
        format!("id:{id}")
    }

    /// The ledger key of a signed statement's nonce (gate and approver changes).
    #[must_use]
    pub fn statement_key(nonce: &str) -> String {
        format!("statement:{nonce}")
    }

    /// The ledger key of a task scope's counter, by its statement nonce.
    #[must_use]
    pub fn task_key(nonce: &str) -> String {
        format!("task:{nonce}")
    }
}

/// The single-use ledger. A ledger that cannot answer refuses with `replayed`: nothing proves the
/// nonce unused.
pub trait Ledger {
    /// `true` when `key` was consumed.
    ///
    /// # Errors
    ///
    /// The ledger cannot be read.
    fn seen(&self, key: &str) -> Result<bool, Refusal>;

    /// The uses a task scope has had.
    ///
    /// # Errors
    ///
    /// The ledger cannot be read.
    fn uses(&self, key: &str) -> Result<u32, Refusal>;

    /// Writes the consumption in one transaction, checking again inside it that no `once` key is
    /// present and the task scope has a use left, so two racing calls cannot both pass.
    ///
    /// # Errors
    ///
    /// `replayed` when a key was consumed meanwhile or the uses ran out; the ledger cannot be
    /// written.
    fn commit(&self, consumption: &Consumption) -> Result<(), Refusal>;
}
