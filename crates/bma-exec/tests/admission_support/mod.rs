//! A recording admission for the release cases: an id is admitted once, until released.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::sync::Mutex;

use bma_broker::Refusal;
use bma_exec::{Admission, ExecResult, Executor};
use bma_types::Code;

/// A durable ledger in miniature: an id is admitted once, until it is released.
#[derive(Default)]
pub struct Ledger {
    pub held: Mutex<HashSet<String>>,
    pub released: Mutex<Vec<String>>,
}

impl Admission for Ledger {
    fn admitted(&self, id: &str, _exp: u64) -> Result<(), Refusal> {
        if self.held.lock().unwrap().insert(id.to_owned()) {
            Ok(())
        } else {
            Err(Code::BrokerRequestReplayed.into())
        }
    }

    fn release(&self, id: &str) {
        self.held.lock().unwrap().remove(id);
        self.released.lock().unwrap().push(id.to_owned());
    }
}

impl Ledger {
    pub fn released(&self, id: &str) -> bool {
        self.released.lock().unwrap().iter().any(|held| held == id)
    }
}

pub async fn run(exec: &Executor, message: &[u8]) -> ExecResult {
    exec.run_json(message).await
}
