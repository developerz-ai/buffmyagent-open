//! `/readyz` needs no bearer, so anyone can ask. Probes that arrive together while the answer
//! is old ask the key service once, not once each (review round 2, B10).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use bma_keysvc::fake::Op;
use bma_sidecar::testing::*;

/// The key service is held in its answer until every probe has had time to arrive: while it
/// is, the 15 that came after the first wait for that one answer. Against a fast key service
/// the probes could run one after another and count 1 with no single flight at all (review
/// round 3, B5).
#[tokio::test(flavor = "multi_thread")]
async fn probes_that_arrive_while_one_is_asking_wait_for_its_answer() {
    let two = TwoReplicas::new();
    two.a.keys.reset_counts();
    let release = two.a.keys.hold_next(Op::Ready);
    let probes: Vec<_> = (0..16)
        .map(|_| {
            let state = two.a.state.clone();
            tokio::spawn(async move { state.key_service_ready().await })
        })
        .collect();
    // The first probe is inside the key service, and the others have been scheduled.
    for _ in 0..200 {
        if two.a.keys.count(Op::Ready, "") > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        two.a.keys.count(Op::Ready, ""),
        1,
        "a probe asked the key service while another was asking"
    );
    release.send(()).unwrap();
    for probe in probes {
        assert_eq!(probe.await.unwrap(), Ok(()));
    }
    assert_eq!(two.a.keys.count(Op::Ready, ""), 1);
}
