//! A drain's wait for calls to leave counts from when it is taken, not from its first poll: a
//! call leaving between the drain's count and its await wakes it at once instead of holding it
//! to the hard stop (the lost wakeup behind a slow `drain_epoch` on macOS).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;
use std::time::Duration;

use bma_exec::work::{WorkFacts, Works};
use bma_types::{ConnectionId, OrgId};
use tokio::time::Instant;

#[tokio::test]
async fn a_call_leaving_before_the_wait_is_polled_still_wakes_it() {
    let works = Works::default();
    let entered = works.enter(WorkFacts {
        org: OrgId::from_str("0192f0c0-1111-7000-8000-000000000001").unwrap(),
        connection: ConnectionId::from_str("0192f0c0-2222-7000-8000-000000000002").unwrap(),
        items: Vec::new(),
        actor: "user:0192f0c0-4444-7000-8000-000000000004".into(),
        person: None,
        membership: None,
        grant: None,
        project: "p".into(),
        run: None,
    });
    let until = Instant::now() + Duration::from_secs(600);
    let changed = works.changed(until);
    drop(entered);
    let woke = tokio::time::timeout(Duration::from_secs(30), changed).await;
    assert!(
        matches!(woke, Ok(Ok(()))),
        "the leave before the first poll woke the wait"
    );
}
