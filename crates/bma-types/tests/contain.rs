//! What a panic ends. A case that ends the process runs in a process of its own: this test binary,
//! started again with `CASE` set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use bma_types::contain::{Alone, Panicked, contained, install};

/// What an upstream or an agent wrote, as a panic could quote it.
const TOLD: &str = "canary-7f3a";

struct Text(String);
impl Alone for Text {}

/// Its drop panics too.
struct Wounded;
impl Drop for Wounded {
    fn drop(&mut self) {
        panic!("in the drop: {TOLD}");
    }
}

fn fails(Text(text): Text) -> usize {
    panic!("cannot read {text}");
}

fn ends() -> Result<usize, Panicked> {
    contained(Text(TOLD.to_owned()), fails)
}

/// Runs `case` in a process of its own: whether it ended well, and what it printed.
fn run(case: &str) -> (bool, String) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "one_case", "--nocapture"])
        .env("CASE", case)
        .output()
        .unwrap();
    let mut printed = String::from_utf8_lossy(&output.stdout).into_owned();
    printed.push_str(&String::from_utf8_lossy(&output.stderr));
    assert!(printed.contains("began"), "{case} did not run:\n{printed}");
    assert!(!printed.contains(TOLD), "{case} quoted a text:\n{printed}");
    (output.status.success(), printed)
}

#[test]
#[ignore = "run by the other tests, with CASE set"]
fn one_case() {
    let Ok(case) = std::env::var("CASE") else {
        return;
    };
    install(|place| eprintln!("at {place}"));
    println!("began");
    match case.as_str() {
        "work" => assert_eq!(ends(), Err(Panicked)),
        "work twice" => assert_eq!((ends(), ends()), (Err(Panicked), Err(Panicked))),
        "work in work" => {
            let outer = |Text(text): Text| {
                assert_eq!(contained(Text(text), fails), Err(Panicked));
                fails(Text(TOLD.to_owned()))
            };
            assert_eq!(contained(Text(TOLD.to_owned()), outer), Err(Panicked));
        }
        "no work" => {
            fails(Text(TOLD.to_owned()));
        }
        "after good work" => {
            assert_eq!(
                contained(Text(TOLD.to_owned()), |text| text.0.len()),
                Ok(TOLD.len())
            );
            let _ = std::panic::catch_unwind(|| fails(Text(TOLD.to_owned())));
        }
        "after work that panicked" => {
            assert_eq!(ends(), Err(Panicked));
            let _ = std::panic::catch_unwind(|| fails(Text(TOLD.to_owned())));
        }
        "on another thread meanwhile" => {
            let beside = |text: Text| std::thread::spawn(|| fails(text)).join().is_err();
            let _ = contained(Text(TOLD.to_owned()), beside);
        }
        "in a drop while it unwinds" => {
            let wounded = |text: Text| {
                let _wounded = Wounded;
                fails(text)
            };
            let _ = contained(Text(TOLD.to_owned()), wounded);
        }
        "again after it was caught inside" => {
            let caught = |text: Text| {
                let _ = std::panic::catch_unwind(|| fails(Text(TOLD.to_owned())));
                fails(text)
            };
            let _ = contained(Text(TOLD.to_owned()), caught);
        }
        other => panic!("no case {other}"),
    }
    println!("went on");
}

#[test]
fn a_panic_in_marked_work_ends_that_work_alone() {
    for case in ["work", "work twice", "work in work"] {
        let (well, printed) = run(case);
        assert!(well && printed.contains("went on"), "{case}:\n{printed}");
        assert!(printed.contains("contain.rs:"), "it says where:\n{printed}");
    }
}

#[test]
fn any_other_panic_ends_the_process() {
    for case in [
        "no work",
        "after good work",
        "after work that panicked",
        "on another thread meanwhile",
        "in a drop while it unwinds",
        "again after it was caught inside",
    ] {
        let (well, printed) = run(case);
        assert!(!well && !printed.contains("went on"), "{case}:\n{printed}");
        assert!(printed.contains("contain.rs:"), "it says where:\n{printed}");
    }
}
