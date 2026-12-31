//! Where the rules cannot hold, nothing starts: not with fewer of them, and not with none. The
//! kernel here lacks what they are made of ([`hidden`]); with it, the same program starts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

#[path = "support/hidden.rs"]
mod hidden;
mod support;

use bma_sandbox::Mode;
use bma_sandbox::version::Version;
use hidden::{Full, Lacks, on_a_full_machine, on_a_kernel_without};
use support::{Home, NOT_HELD, held_here, text, works};

const STARTED: &str = "echo started > started";

fn started(home: &Home) -> bool {
    home.path(".helper/work/one/started").exists()
}

#[test]
fn nothing_starts_on_a_kernel_that_holds_nothing_whatever_was_asked_for() {
    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, move || {
            for mode in Mode::ALL {
                let home = Home::in_mode(mode);
                for version in Version::ALL {
                    let ran = home.sh(Some(version), STARTED);
                    let said = text(&ran);
                    assert_eq!(
                        ran.status.code(),
                        Some(NOT_HELD),
                        "{lacks:?} {mode:?}\n{said}"
                    );
                    assert!(!started(&home), "{lacks:?} {mode:?} {version:?}");
                }
                // It is the rules that are missing: the program itself would run.
                assert!(home.sh(None, STARTED).status.success());
                assert!(started(&home));
            }
        });
    }
}

#[test]
fn such_a_kernel_is_said_to_hold_nothing_before_anything_is_started() {
    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, move || {
            let why = bma_sandbox::here().unwrap_err();
            assert_eq!(why.cause(), lacks.cause());
            assert!(why.holds_nothing());
            assert_eq!(bma_sandbox::modes(), [], "{lacks:?}: hello offers a mode");
            for mode in Mode::ALL {
                let home = Home::in_mode(mode);
                assert_eq!(bma_sandbox::check(&home.reach), Err(why.clone()));
            }
        });
    }
}

/// A trial that failed says nothing about the kernel: were it "holds nothing", a person who agreed to
/// that would get servers without rules on a machine that has them.
#[test]
fn a_machine_with_no_room_to_try_the_rules_is_not_one_that_has_none() {
    if !held_here() {
        return;
    }
    for full in Full::ALL {
        on_a_full_machine(full, move || {
            let why = bma_sandbox::here().unwrap_err();
            assert_eq!(why.cause(), "failed", "{full:?}");
            assert!(!why.holds_nothing(), "{full:?}");
            assert_eq!(bma_sandbox::modes(), [], "{full:?}");
            let home = Home::new();
            assert_eq!(bma_sandbox::check(&home.reach), Err(why), "{full:?}");
        });
    }
}

#[test]
fn where_the_rules_hold_both_modes_are_offered_and_the_program_starts() {
    if !held_here() {
        return;
    }
    assert_eq!(bma_sandbox::modes(), [Mode::Fs, Mode::FsNonet]);
    for mode in Mode::ALL {
        let home = Home::in_mode(mode);
        works(&home, STARTED);
        assert!(started(&home));
    }
}
