//! Crash recovery: a run the previous daemon left is stopped from its record; a record whose pid
//! now names another process (a reused pid) signals nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_proc::{Record, Records};
use support::{Cleanup, in_session, running, scratch, sh, spawner, stat, until};

#[tokio::test(flavor = "multi_thread")]
async fn a_left_run_is_stopped_and_its_record_removed() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let records = Records::new(&dir.path().join("runs"));
    let child = spawner()
        .with_records(records.clone())
        .spawn(
            "left",
            sh(dir.path(), "w", "trap '' INT TERM; sleep 600 & sleep 600"),
        )
        .unwrap();
    let session = child.pid();
    cleanup.session(session);
    assert!(until(Duration::from_secs(5), || in_session(session).len() >= 2).await);
    let listed = records.list();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].run.as_str(), listed[0].pid), ("left", session));

    // The daemon "crashes": its handle is forgotten without the kill a drop would do.
    std::mem::forget(child);
    let recovered = records.recover().await;
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].run, "left");
    assert_eq!(recovered[0].stopped.survivors, 0, "{recovered:?}");
    assert!(recovered[0].stopped.stopped >= 2, "{recovered:?}");
    assert!(in_session(session).is_empty());
    assert!(records.list().is_empty(), "the record is removed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reused_pid_is_never_signalled() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    // A live process in its own session, standing in for whatever took the recorded pid.
    let bystander = spawner()
        .spawn(
            "bystander",
            sh(dir.path(), "w", "sleep 600 & exec sleep 600"),
        )
        .unwrap();
    let pid = bystander.pid();
    cleanup.session(pid);
    // The trampoline, the program and its sleeper.
    assert!(until(Duration::from_secs(5), || in_session(pid).len() == 3).await);
    let (.., start) = stat(pid).unwrap();

    let records = Records::new(&dir.path().join("runs"));
    let forged = Record {
        run: "old-run".into(),
        pid,
        group: pid,
        start: start.saturating_sub(1),
        boot: bma_proc::records::boot_id(),
        members: Vec::new(),
    };
    std::fs::create_dir_all(dir.path().join("runs")).unwrap();
    std::fs::write(
        dir.path().join("runs/old-run.json"),
        serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    let recovered = records.recover().await;
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].stopped, bma_proc::Stopped::default());
    assert!(running(pid));
    assert_eq!(
        in_session(pid).len(),
        3,
        "nothing of the bystander was touched"
    );
    assert!(records.list().is_empty());
    bystander.stop(bma_proc::StopMode::Kill).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_of_another_boot_or_of_none_signals_nothing() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let bystander = spawner()
        .spawn("same", sh(dir.path(), "w", "exec sleep 600"))
        .unwrap();
    let pid = bystander.pid();
    cleanup.session(pid);
    let (.., start) = stat(pid).unwrap();
    let runs = dir.path().join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    // The very pid and start: only the boot differs, or is not recorded at all.
    for (run, boot) in [("other-boot", Some("not-this-boot")), ("no-boot", None)] {
        let record = Record {
            run: run.into(),
            pid,
            group: pid,
            start,
            boot: boot.map(str::to_owned),
            members: vec![(pid, start)],
        };
        std::fs::write(
            runs.join(format!("{run}.json")),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
    }
    let recovered = Records::new(&runs).recover().await;
    assert_eq!(recovered.len(), 2);
    assert!(
        recovered
            .iter()
            .all(|r| r.stopped == bma_proc::Stopped::default())
    );
    assert!(running(pid), "a process of this boot was signalled");
    assert!(Records::new(&runs).list().is_empty());
    bystander.stop(bma_proc::StopMode::Kill).await;
}

/// The trampoline is gone: only recorded members whose start still matches are stopped.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_without_its_trampoline_stops_only_what_it_recorded() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let spawn = |name: &str| {
        spawner()
            .spawn(name, sh(dir.path(), name, "exec sleep 600"))
            .unwrap()
    };
    let (recorded, other) = (spawn("recorded"), spawn("other"));
    cleanup.session(recorded.pid());
    cleanup.session(other.pid());
    let program = |child: &bma_proc::Child| {
        let mut found = None;
        for pid in in_session(child.pid()) {
            if pid != child.pid() {
                found = Some(pid);
            }
        }
        found
    };
    assert!(
        until(Duration::from_secs(5), || program(&recorded).is_some()
            && program(&other).is_some())
        .await
    );
    let (mine, theirs) = (program(&recorded).unwrap(), program(&other).unwrap());
    let (.., mine_start) = stat(mine).unwrap();
    let runs = dir.path().join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    let record = Record {
        run: "left".into(),
        // A trampoline whose pid now names the other run's trampoline (another start): neither
        // it nor its session is matched.
        pid: other.pid(),
        group: other.pid(),
        start: 1,
        boot: bma_proc::records::boot_id(),
        members: vec![(mine, mine_start), (theirs, 1)],
    };
    std::fs::write(runs.join("left.json"), serde_json::to_vec(&record).unwrap()).unwrap();
    let recovered = Records::new(&runs).recover().await;
    assert_eq!(recovered[0].stopped.survivors, 0, "{recovered:?}");
    assert!(until(Duration::from_secs(5), || !running(mine)).await);
    assert!(
        running(theirs),
        "a pid recorded with another start is not the run's"
    );
    other.stop(bma_proc::StopMode::Kill).await;
    recorded.stop(bma_proc::StopMode::Kill).await;
}

#[test]
fn a_record_that_is_not_a_run_is_ignored() {
    let dir = scratch();
    let runs = dir.path().join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    for (name, text) in [
        (
            "a.json",
            r#"{"run":"../x","pid":4242,"group":4242,"start":1}"#,
        ),
        ("b.json", r#"{"run":"b","pid":1,"group":1,"start":1}"#),
        ("c.json", r#"{"run":"c","pid":4242,"group":7,"start":1}"#),
        ("d.json", "garbage"),
    ] {
        std::fs::write(runs.join(name), text).unwrap();
    }
    assert!(Records::new(&runs).list().is_empty());
}
