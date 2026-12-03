//! The ledger re-checks inside its write transaction: two callers racing to consume one nonce, or
//! the last use of a task scope, get exactly one success.

#![cfg(test)]

mod support;

use std::sync::{Arc, Barrier};

use bma_approval::ledger::{Consumption, Ledger, TaskUse};

fn race(consumption: Consumption, name: &str) -> usize {
    let (ledger, _) = support::ledger(name);
    let ledger = Arc::new(ledger);
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (ledger, barrier, consumption) =
                (ledger.clone(), barrier.clone(), consumption.clone());
            std::thread::spawn(move || {
                barrier.wait();
                ledger.commit(&consumption).is_ok()
            })
        })
        .collect();
    handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .filter(|ok| *ok)
        .count()
}

#[test]
fn one_nonce_is_consumed_once_under_a_race() {
    let consumption = Consumption {
        once: vec![Consumption::nonce_key("AAAAAAAAAAAAAAAAAAAAAA")],
        until: support::EXP,
        task: None,
    };
    assert_eq!(race(consumption, "race-nonce"), 1);
}

#[test]
fn the_last_task_use_is_taken_once_under_a_race() {
    let consumption = Consumption {
        once: Vec::new(),
        until: support::EXP,
        task: Some(TaskUse {
            key: Consumption::task_key("AAECAwQFBgcICQoLDA0ODw"),
            max_uses: 3,
            until: support::EXP,
        }),
    };
    assert_eq!(race(consumption, "race-task"), 3);
}
