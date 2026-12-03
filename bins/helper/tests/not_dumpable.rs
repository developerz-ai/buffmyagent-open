//! The daemon makes itself not dumpable (`PR_SET_DUMPABLE` 0): another process of the same user
//! cannot read its environment, memory or open files. Linux only.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use support::seed::enrol;
use support::{ORG_A, World};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemons_proc_entries_are_closed_to_its_own_user() {
    if rustix::process::geteuid().is_root() {
        // root reads any process's entries whatever its dumpable flag: nothing to show here.
        eprintln!("skipped: run as root, which /proc does not refuse");
        return;
    }
    let world = World::new().await;
    enrol(&world, "acme", ORG_A, Vec::new());
    let helper = world.start_with(false);
    let mut device = world.node.accept().await;
    device.frame("hello").await;
    let pid = helper.pid();
    for entry in ["environ", "mem", "fd"] {
        let path = format!("/proc/{pid}/{entry}");
        let read = if entry == "fd" {
            std::fs::read_dir(&path).map(|_| ())
        } else {
            std::fs::read(&path).map(|_| ())
        };
        let error = read.expect_err(&path);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{path}");
    }
    assert!(helper.stop().await.success());
}
