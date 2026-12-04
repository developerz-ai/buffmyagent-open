//! A run tree: a parent with two delegates and one grandchild delegate, each a real run with a
//! child of its own. `stop_tree` on the parent leaves no process of any of them, by `/proc`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use bma_proc::{RunTree, StopMode};
use bma_types::Code;
use support::{Cleanup, in_session, scratch, sh, spawner, until};

const STUBBORN: &str = "trap '' INT TERM; sleep 600 & sleep 600";

#[tokio::test(flavor = "multi_thread")]
async fn stopping_the_parent_leaves_no_process_and_a_third_level_is_refused() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let tree = RunTree::new();
    let spawner = spawner();
    let runs = [
        ("parent", None),
        ("delegate-a", Some("parent")),
        ("delegate-b", Some("parent")),
        ("grandchild", Some("delegate-a")),
    ];
    let mut sessions = Vec::new();
    for (run, parent) in runs {
        tree.register(run, parent).unwrap();
        let child = spawner.spawn(run, sh(dir.path(), run, STUBBORN)).unwrap();
        cleanup.session(child.pid());
        sessions.push(child.pid());
        tree.attach(run, Arc::new(child)).unwrap();
    }
    for session in &sessions {
        assert!(until(Duration::from_secs(5), || in_session(*session).len() >= 2).await);
    }

    assert_eq!(
        tree.register("great-grandchild", Some("grandchild")),
        Err(Code::HelperRunLimit),
        "a third level of delegation is refused before anything starts"
    );

    let stopped = tree.stop_tree("parent", StopMode::Graceful).await.unwrap();
    for session in &sessions {
        assert!(
            in_session(*session).is_empty(),
            "session {session} survived"
        );
    }
    assert_eq!(stopped.survivors, 0, "{stopped:?}");
    assert!(stopped.stopped >= 8, "{stopped:?}");
    assert_eq!(
        tree.register("late", Some("delegate-b")),
        Err(Code::HelperRunLimit),
        "no delegate registers below a stopping run"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_a_delegate_leaves_its_parent_and_sibling_running() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let tree = RunTree::new();
    let spawner = spawner();
    let mut pids = Vec::new();
    for (run, parent) in [("p", None), ("d1", Some("p")), ("d2", Some("p"))] {
        tree.register(run, parent).unwrap();
        let child = spawner.spawn(run, sh(dir.path(), run, STUBBORN)).unwrap();
        cleanup.session(child.pid());
        pids.push(child.pid());
        tree.attach(run, Arc::new(child)).unwrap();
    }
    for pid in &pids {
        assert!(until(Duration::from_secs(5), || in_session(*pid).len() >= 2).await);
    }
    let stopped = tree.stop_tree("d1", StopMode::Kill).await.unwrap();
    assert_eq!(stopped.survivors, 0);
    assert!(in_session(pids[1]).is_empty());
    assert!(in_session(pids[0]).len() >= 2);
    assert!(in_session(pids[2]).len() >= 2);
    tree.stop_tree("p", StopMode::Kill).await.unwrap();
    assert!(pids.iter().all(|pid| in_session(*pid).is_empty()));
}

/// A delegate registered before its parent's stop and attached during it: whichever lands
/// first, nothing of it runs unsupervised after the stop.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegate_attached_while_its_tree_stops_is_never_left_running() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let spawner = spawner();
    for round in 0..5 {
        let tree = Arc::new(RunTree::new());
        let (parent, late) = (format!("p{round}"), format!("late{round}"));
        tree.register(&parent, None).unwrap();
        let first = spawner
            .spawn(&parent, sh(dir.path(), &parent, STUBBORN))
            .unwrap();
        cleanup.session(first.pid());
        tree.attach(&parent, Arc::new(first)).unwrap();
        tree.register(&late, Some(&parent)).unwrap();
        let child = spawner
            .spawn(&late, sh(dir.path(), &late, STUBBORN))
            .unwrap();
        let session = child.pid();
        cleanup.session(session);
        assert!(until(Duration::from_secs(5), || in_session(session).len() >= 2).await);
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let stopping = {
            let (tree, barrier, parent) = (tree.clone(), barrier.clone(), parent.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                tree.stop_tree(&parent, StopMode::Kill).await.unwrap()
            })
        };
        barrier.wait().await;
        if round % 2 == 0 {
            tokio::task::yield_now().await;
        }
        let attached = tree.attach(&late, Arc::new(child));
        stopping.await.unwrap();
        if let Err(code) = attached {
            assert_eq!(code, Code::HelperRunLimit, "refused as stopping");
        }
        assert!(
            until(Duration::from_secs(5), || in_session(session).is_empty()).await,
            "round {round}: the late delegate survived the stop (attached: {attached:?})"
        );
    }
}
