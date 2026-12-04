//! A run's record is written whole or not at all, and once a stop or a recovery removed it,
//! nothing writes it again: the run's own thread only replaces a record that is there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_proc::{Records, StopMode};
use support::{Cleanup, in_session, scratch, sh, spawner, until};

const ROUNDS: usize = 30;

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_run_never_gets_its_record_back() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let records = Records::new(&dir.path().join("runs"));
    for round in 0..ROUNDS {
        let run = format!("stopped-{round}");
        let child = spawner()
            .with_records(records.clone())
            .spawn(&run, sh(dir.path(), &run, "sleep 600 & exec sleep 600"))
            .unwrap();
        cleanup.session(child.pid());
        assert!(
            until(Duration::from_secs(5), || in_session(child.pid()).len()
                >= 3)
            .await
        );
        assert_eq!(child.stop(StopMode::Kill).await.survivors, 0);
        assert!(
            records.list().is_empty(),
            "round {round}: removed by the stop"
        );
        child.wait().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(records.list().is_empty(), "round {round}: written again");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovered_run_never_gets_its_record_back() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let records = Records::new(&dir.path().join("runs"));
    for round in 0..ROUNDS {
        let run = format!("left-{round}");
        let child = spawner()
            .with_records(records.clone())
            .spawn(&run, sh(dir.path(), &run, "sleep 600 & exec sleep 600"))
            .unwrap();
        let session = child.pid();
        cleanup.session(session);
        assert!(until(Duration::from_secs(5), || in_session(session).len() >= 3).await);
        // The daemon "crashes": the handle is forgotten, its thread keeps running.
        std::mem::forget(child);
        let recovered = records.recover().await;
        assert_eq!(recovered[0].stopped.survivors, 0, "{recovered:?}");
        assert!(
            records.list().is_empty(),
            "round {round}: removed by the recovery"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(records.list().is_empty(), "round {round}: written again");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_is_replaced_whole_never_rewritten_in_place() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let runs = dir.path().join("runs");
    let records = Records::new(&runs);
    let child = spawner()
        .with_records(records.clone())
        .spawn("whole", sh(dir.path(), "w", "exec sleep 600"))
        .unwrap();
    cleanup.session(child.pid());
    let file = runs.join("whole.json");
    let before = std::fs::read(&file).unwrap();
    // A second name for the same inode: an in-place rewrite would show through it.
    let other = runs.join("other-name");
    std::fs::hard_link(&file, &other).unwrap();
    assert!(
        until(Duration::from_secs(5), || in_session(child.pid()).len()
            >= 2)
        .await
    );
    // The scan every 5 s records the program: the record changes.
    assert!(
        until(Duration::from_secs(8), || std::fs::read(&file).unwrap()
            != before)
        .await,
        "the members were recorded"
    );
    assert_eq!(std::fs::read(&other).unwrap(), before, "written in place");
    let leftovers: Vec<_> = std::fs::read_dir(&runs)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    child.stop(StopMode::Kill).await;
}
