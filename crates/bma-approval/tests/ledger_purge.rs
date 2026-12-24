//! `Consumed::purge` drops a record only past its life, and what it dropped stays spent whatever
//! the clock says next.

#![cfg(test)]

mod support;

use bma_approval::consumed::Consumed;
use bma_approval::ledger::{Consumption, Ledger, TaskUse};
use bma_approval::{Reason, Refusal};
use support::{NOW, ledger};

const UNTIL: u64 = NOW + 120;

fn nonce(name: &str, until: u64) -> Consumption {
    Consumption {
        once: vec![Consumption::nonce_key(name)],
        until,
        task: None,
    }
}

/// One use of a task scope of two uses, by the request `name`.
fn task(name: &str, until: u64) -> Consumption {
    Consumption {
        task: Some(TaskUse {
            key: Consumption::task_key("scope"),
            max_uses: 2,
            until: UNTIL,
        }),
        ..nonce(name, until)
    }
}

fn held(ledger: &Consumed) -> (bool, u32) {
    (
        ledger.seen(&Consumption::nonce_key("a")).unwrap(),
        ledger.uses(&Consumption::task_key("scope")).unwrap(),
    )
}

#[test]
fn a_record_is_kept_through_its_last_second_and_dropped_after_it() {
    let (ledger, _) = ledger("purge-boundary");
    ledger.commit(&task("a", UNTIL)).unwrap();
    ledger.purge(UNTIL).unwrap();
    assert_eq!(held(&ledger), (true, 1));
    ledger.purge(UNTIL + 1).unwrap();
    assert_eq!(held(&ledger), (false, 0));
    // Later calls are not touched by what was dropped.
    ledger.commit(&nonce("b", UNTIL + 1)).unwrap();
}

#[test]
fn what_a_purge_dropped_stays_spent_when_the_clock_goes_back() {
    let (ledger, path) = ledger("purge-clock");
    let replayed = Err(Refusal::approval(Reason::Replayed));
    ledger.commit(&task("a", UNTIL)).unwrap();
    // The clock ran a day ahead at a purge, then was set right.
    ledger.purge(NOW + 86_400).unwrap();
    assert_eq!(held(&ledger), (false, 0));
    assert_eq!(ledger.commit(&nonce("a", UNTIL)), replayed);
    drop(ledger);
    let ledger = Consumed::open(&path).unwrap();
    assert_eq!(ledger.commit(&nonce("a", UNTIL)), replayed);
    // The counter of a scope that was dropped does not start again either, for a request that
    // itself lives longer.
    assert_eq!(ledger.commit(&task("c", UNTIL + 600)), replayed);
    // Only what could have been dropped is refused: not every call until the clock catches up.
    ledger.commit(&nonce("d", UNTIL + 1)).unwrap();
}
