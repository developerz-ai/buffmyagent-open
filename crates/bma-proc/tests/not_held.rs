//! The rules of a run are looked at before it starts, and once more when it does: where they cannot
//! hold then, its program is not started.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

#[path = "../../bma-sandbox/tests/support/hidden.rs"]
mod hidden;
mod support;

use bma_proc::Sandbox;
use bma_proc::trampoline::NOT_HELD;
use bma_sandbox::Reach;
use hidden::{Lacks, on_a_kernel_without};
use support::{Cleanup, scratch, sh, spawner};

/// The status of a run that is `held` or not, and whether its program ran.
async fn started(held: bool) -> (Option<i32>, bool) {
    let dir = scratch();
    let at = dir.path().canonicalize().unwrap();
    std::fs::create_dir(at.join("home")).unwrap();
    let mut spec = sh(&at, "w", "echo > ran");
    if held {
        spec.sandbox = Sandbox::Keys(Box::new(Reach {
            home: at.join("home"),
            own: vec![at.join("w")],
            ..Reach::default()
        }));
    }
    let child = spawner().spawn("held", spec).unwrap();
    let mut cleanup = Cleanup::default();
    cleanup.session(child.pid());
    let exit = child.wait().await;
    (exit.code, at.join("w/ran").exists())
}

#[test]
fn a_program_whose_rules_cannot_hold_is_not_started() {
    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build();
            runtime.unwrap().block_on(async {
                assert_eq!(started(true).await, (Some(NOT_HELD), false), "{lacks:?}");
                // Under no rules it runs there.
                assert_eq!(started(false).await, (Some(0), true), "{lacks:?}");
            });
        });
    }
}
