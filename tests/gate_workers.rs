//! The gate sizes cargo and nextest workers from a memory cap, not from CPU count alone. Sourcing
//! `bin/lib.sh` makes the plan reproducible without running cargo: with `BMA_GATE_CPUS` fixed,
//! only the cap changes. The last test reads `bin/check` so the plan cannot be dropped or moved
//! behind a stage.
#![cfg(unix)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Bash, with the gate's own library sourced. No other part of the gate runs: `set -euo pipefail`
/// is not needed for a plan that only reads numbers and prints them.
fn bash(script: &str, memory_mib: Option<u32>, cpus: u32) -> Output {
    let mut command = Command::new("bash");
    command
        .current_dir(root())
        .args(["-c", script])
        .env("BMA_GATE_CPUS", cpus.to_string());
    match memory_mib {
        Some(mib) => {
            command.env("BMA_GATE_MEMORY_MIB", mib.to_string());
        }
        None => {
            command.env_remove("BMA_GATE_MEMORY_MIB");
        }
    }
    command.output().unwrap()
}

/// Runs the plan printer and returns what it said.
fn plan(memory_mib: u32, cpus: u32) -> String {
    let out = bash(
        "source bin/lib.sh; gate_plan_report",
        Some(memory_mib),
        cpus,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The three printed numbers: budget in MiB, build jobs and test threads.
fn numbers(said: &str) -> (u32, u32, u32) {
    let value = |label: &str| -> u32 {
        let line = said
            .lines()
            .find(|found| found.starts_with(label))
            .unwrap_or_else(|| panic!("no {label:?} in {said:?}"));
        let value = line
            .split_whitespace()
            .nth(3)
            .unwrap_or_else(|| panic!("no number in {line:?}"));
        value
            .parse()
            .unwrap_or_else(|_| panic!("no number in {line:?}"))
    };
    (
        value("gate memory budget:"),
        value("gate build jobs:"),
        value("gate test threads:"),
    )
}

#[test]
fn a_lower_cap_plans_fewer_workers_with_the_cpu_count_fixed() {
    let cpus = 16;
    let high = plan(32768, cpus);
    let low = plan(2560, cpus);
    let (high_budget, high_build, high_threads) = numbers(&high);
    let (low_budget, low_build, low_threads) = numbers(&low);
    assert_eq!((high_budget, low_budget), (32768, 2560));
    assert!(
        low_build < high_build,
        "build jobs: {high_build} to {low_build}"
    );
    assert!(
        low_threads < high_threads,
        "test threads: {high_threads} to {low_threads}"
    );
    assert!(low.contains("gate build jobs: 2\n"), "{low}");
    assert!(low.contains("gate test threads: 2\n"), "{low}");
}

#[test]
fn a_cap_with_room_for_many_workers_still_clamps_to_the_cpu_count() {
    // 48 GiB leaves room for over 90 workers at 512 MiB each, but four CPUs is the ceiling.
    let said = plan(49152, 4);
    assert_eq!(numbers(&said), (49152, 4, 4), "{said}");
    // One worker at least, even where the reserve leaves no room under the cap.
    let said = plan(1024, 8);
    assert_eq!(numbers(&said), (1024, 1, 1), "{said}");
}

#[test]
fn the_printer_exports_the_counts_the_calls_use() {
    let script = "source bin/lib.sh; gate_plan_report; printf '%s %s\\n' \"$CARGO_BUILD_JOBS\" \"$NEXTEST_TEST_THREADS\"";
    let out = bash(script, Some(2048), 12);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8(out.stdout).unwrap();
    let (_, build, threads) = numbers(&said);
    assert!(
        said.trim_end().ends_with(&format!("{build} {threads}")),
        "{said}"
    );
}

#[test]
fn the_budget_line_names_the_budget_that_was_chosen() {
    // With no override, the planner must report the cap it resolved. A bare label with no number
    // reads as a budget nobody checked, and is what the gate prints today outside a test.
    let out = bash("source bin/lib.sh; gate_plan_report", None, 4);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8(out.stdout).unwrap();
    let (budget, jobs, _) = numbers(&said);
    assert!(budget > 0, "the resolved budget is not printed: {said}");
    assert!(jobs >= 1, "{said}");
}

#[test]
fn the_plan_is_printed_before_the_gate_starts_its_stages() {
    let check = fs::read_to_string(root().join("bin/check")).unwrap();
    let first_stage = check
        .find("echo '→ ")
        .unwrap_or_else(|| panic!("no stage in bin/check"));
    let plan = check
        .find("gate_plan_report")
        .unwrap_or_else(|| panic!("no plan printer in bin/check"));
    assert!(
        plan < first_stage,
        "plan at {plan}, first stage at {first_stage}"
    );
    // Every stage a gate prints is preceded by the plan, and no stage took it out.
    let stages = [
        "echo '→ format'",
        "echo '→ lints'",
        "echo '→ supply chain'",
        "echo '→ tests'",
        "echo '→ vectors'",
    ];
    for stage in stages {
        assert!(check.contains(stage), "no {stage:?} in bin/check");
    }
    assert_eq!(check.matches("echo '→ ").count(), stages.len());
    assert_eq!(check.matches("gate_plan_report").count(), 1);
    assert_eq!(first_stage, check.find("echo '→ format'").unwrap());
    // Dropping a check to save memory is not the fix.
    for kept in [
        "cargo fmt -p bma-workspace -- --check || unformatted=1\n",
        "cargo clippy --workspace --all-targets --locked -- -D warnings\n",
        "cargo deny --workspace check\n",
        "bin/test\n",
        "bin/vectors --check\n",
    ] {
        assert!(check.contains(kept), "{kept} is no longer in the gate");
    }
}

/// The printer's words are a contract: a script that renamed a line would break whoever reads it.
#[test]
fn the_plan_lines_say_what_they_mean() {
    let said = plan(8192, 2);
    for line in [
        "gate memory budget: 8192 MiB",
        "gate build jobs: 2",
        "gate test threads: 2",
    ] {
        assert!(said.contains(line), "no {line:?} in {said:?}");
    }
    assert!(root().join("bin/check").is_file());
}

/// The shell rule lives in tests/early_readers.rs; a new pipe in bin/lib.sh would break the gate.
#[test]
fn the_planner_has_no_early_reader_pipes() {
    let lib = fs::read_to_string(root().join("bin/lib.sh")).unwrap();
    let plan = lib
        .split("GATE_MEMORY_FALLBACK_MIB")
        .nth(1)
        .unwrap_or_else(|| panic!("the planner is not in bin/lib.sh"));
    for line in plan.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        assert!(
            !line.split('|').skip(1).any(|part| {
                let part = part.trim_start().trim_start_matches('&');
                part.starts_with("head ")
                    || part.starts_with("grep -q")
                    || part.starts_with("grep -m")
            }),
            "an early reader in the planner: {line}"
        );
    }
}
