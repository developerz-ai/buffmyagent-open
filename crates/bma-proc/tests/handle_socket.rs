//! Run handles on real runs: a handle is admitted only from a process of its own run's session
//! (read from the kernel), never from another run, another user, or after the run ended.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use bma_proc::{RUN_HANDLE_VAR, StopMode, spawn_with_handle};
use bma_shim::run_gate::Seen;
use bma_shim::run_mode::{OsProcesses, own_session, own_uid};
use bma_shim::{Peer, RunHandles};
use bma_types::Code;
use support::{Cleanup, in_session, scratch, sh, spawner, until};

/// The handle as the run sees it, from its environment.
fn handle_of(pid: i32) -> String {
    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    let prefix = format!("{RUN_HANDLE_VAR}=");
    environ
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(prefix.as_bytes()))
        .map(|value| String::from_utf8(value.to_vec()).unwrap())
        .expect("the run has its handle")
}

fn peer(pid: i32) -> Peer {
    Peer {
        pid: Some(pid),
        uid: own_uid(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handle_from_another_run_or_another_user_is_refused() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let handles = Arc::new(RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ));
    let spawner = spawner();
    let script = "sleep 600 & exec sleep 600";
    let (run_a, lease_a) =
        spawn_with_handle(&spawner, &handles, "run-a", sh(dir.path(), "a", script))
            .await
            .unwrap();
    cleanup.session(run_a.pid());
    let (run_b, _lease_b) =
        spawn_with_handle(&spawner, &handles, "run-b", sh(dir.path(), "b", script))
            .await
            .unwrap();
    cleanup.session(run_b.pid());
    for run in [&run_a, &run_b] {
        let pid = run.pid();
        assert!(until(Duration::from_secs(5), || in_session(pid).len() == 3).await);
    }
    // The trampoline is not dumpable: its environment is read from the program's.
    let handle_a = handle_of(support::program_pid(run_a.pid()).await);
    let handle_b = handle_of(support::program_pid(run_b.pid()).await);
    assert_ne!(handle_a, handle_b);

    // From inside run A (its leader, and a child of it): admitted, as run A.
    let a_child = in_session(run_a.pid())
        .into_iter()
        .find(|pid| *pid != run_a.pid())
        .unwrap();
    for pid in [run_a.pid(), a_child] {
        let admitted = handles
            .admit(&handle_a, handles.observe(peer(pid)))
            .unwrap();
        assert_eq!(admitted.run, "run-a");
    }
    // A's handle from inside run B: refused.
    assert_eq!(
        handles
            .admit(&handle_a, handles.observe(peer(run_b.pid())))
            .err(),
        Some(Code::HelperRunHandleRefused)
    );
    // From this test process (the daemon's own session): refused.
    let me = i32::try_from(std::process::id()).unwrap();
    assert_eq!(
        handles.admit(&handle_a, handles.observe(peer(me))).err(),
        Some(Code::HelperRunHandleRefused)
    );
    // Another user inside run A's tree: refused.
    let seen = handles.observe(peer(run_a.pid()));
    let other = Seen {
        uid: own_uid().wrapping_add(1),
        tree: seen.tree,
    };
    assert_eq!(
        handles.admit(&handle_a, other).err(),
        Some(Code::HelperRunHandleRefused)
    );
    // After the run ended: refused, even from its own tree.
    run_a.stop(StopMode::Kill).await;
    drop(lease_a);
    assert_eq!(
        handles.admit(&handle_a, seen).err(),
        Some(Code::HelperRunHandleRefused)
    );
    run_b.stop(StopMode::Kill).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_spawn_ends_its_handle() {
    let dir = scratch();
    let handles = Arc::new(RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ));
    let mut spec = sh(dir.path(), "w", "true");
    spec.proxy = Some(bma_proc::ProxySetting {
        address: "http://proxy.example.com:3128".into(),
        needs_login: true,
    });
    let refused = spawn_with_handle(&spawner(), &handles, "run-x", spec)
        .await
        .err();
    assert_eq!(refused, Some(Code::HostProxyRefused));
    // The run id can be issued again: nothing of the failed one is attached.
    let (child, _lease) =
        spawn_with_handle(&spawner(), &handles, "run-x", sh(dir.path(), "v", "true"))
            .await
            .unwrap();
    child.wait().await;
}
