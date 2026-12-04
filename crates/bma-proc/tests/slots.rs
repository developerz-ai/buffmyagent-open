//! Slots: a cap per helper and per project, a queue fair by owner, and a full queue refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::time::Duration;

use bma_proc::slots::MAX_WAITING;
use bma_proc::{SlotLimits, Slots};
use bma_types::Code;

#[tokio::test]
async fn a_third_run_with_cap_2_waits_fairly_behind_another_owners_first() {
    let slots = Slots::new(SlotLimits::default()).unwrap();
    let a1 = slots.acquire("ana", "p1").await.unwrap();
    let _a2 = slots.acquire("ana", "p2").await.unwrap();
    assert_eq!(
        slots.try_acquire("ana", "p3").err(),
        Some(Code::HelperRunLimit)
    );

    let a3 = tokio::spawn({
        let slots = slots.clone();
        async move { slots.acquire("ana", "p3").await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b1 = tokio::spawn({
        let slots = slots.clone();
        async move { slots.acquire("ben", "p4").await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!a3.is_finished() && !b1.is_finished());

    drop(a1);
    let b1 = tokio::time::timeout(Duration::from_secs(2), b1)
        .await
        .expect("ben's first run got the freed slot")
        .unwrap()
        .unwrap();
    assert!(!a3.is_finished(), "ana's third run still waits");
    assert_eq!(slots.active(), 2);
    drop(b1);
    let a3 = tokio::time::timeout(Duration::from_secs(2), a3)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(slots.active(), 2);
    drop(a3);
}

#[tokio::test]
async fn the_cap_per_project_holds_while_another_project_runs() {
    let slots = Slots::new(SlotLimits {
        per_helper: 4,
        per_project: 1,
    })
    .unwrap();
    let p1 = slots.acquire("ana", "p1").await.unwrap();
    assert_eq!(
        slots.try_acquire("ben", "p1").err(),
        Some(Code::HelperRunLimit)
    );
    let waiting = tokio::spawn({
        let slots = slots.clone();
        async move { slots.acquire("ben", "p1").await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Another project is not held back by the queue for p1.
    let _p2 = tokio::time::timeout(Duration::from_secs(1), slots.acquire("cleo", "p2"))
        .await
        .unwrap()
        .unwrap();
    assert!(!waiting.is_finished());
    drop(p1);
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_waiter_that_gives_up_leaves_the_queue_and_frees_nothing_twice() {
    let slots = Slots::new(SlotLimits {
        per_helper: 1,
        per_project: 1,
    })
    .unwrap();
    let held = slots.acquire("ana", "p").await.unwrap();
    let gave_up = tokio::time::timeout(Duration::from_millis(50), slots.acquire("ben", "p")).await;
    assert!(gave_up.is_err());
    drop(held);
    assert_eq!(slots.active(), 0);
    let again = slots.try_acquire("cleo", "p").unwrap();
    assert_eq!(slots.active(), 1);
    drop(again);
    assert_eq!(slots.active(), 0);
}

#[tokio::test]
async fn a_full_queue_and_an_out_of_range_setting_are_refused() {
    for (per_helper, per_project) in [(0, 0), (33, 1), (2, 3), (2, 0)] {
        assert_eq!(
            Slots::new(SlotLimits {
                per_helper,
                per_project
            })
            .err(),
            Some(Code::HelperRunLimit)
        );
    }
    let slots = Slots::new(SlotLimits {
        per_helper: 1,
        per_project: 1,
    })
    .unwrap();
    let _held = slots.acquire("ana", "p").await.unwrap();
    let mut waiters = Vec::new();
    for n in 0..MAX_WAITING {
        let slots = slots.clone();
        waiters.push(tokio::spawn(async move {
            slots.acquire(&format!("o{n}"), "p").await
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        slots.acquire("late", "p").await.err(),
        Some(Code::HelperRunLimit)
    );
    for waiter in waiters {
        waiter.abort();
    }
}
