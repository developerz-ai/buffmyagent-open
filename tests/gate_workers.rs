//! The gate sizes cargo and nextest workers from a memory cap, not from CPU count alone. Sourcing
//! `bin/lib.sh` makes the plan reproducible without running cargo: with `BMA_GATE_CPUS` fixed,
//! only the cap changes. Stand-in tools exercise the real gate without compiling the workspace.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Bash, with inherited plans removed so only this invocation can export the worker counts.
fn bash(script: &str, memory_mib: Option<u32>, cpus: u32) -> Output {
    let mut command = Command::new("bash");
    command
        .current_dir(root())
        .args(["-euo", "pipefail", "-c", script])
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("NEXTEST_TEST_THREADS")
        .env_remove("BMA_GATE_RESOLVED_MIB")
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
    let script = r#"source bin/lib.sh; gate_plan_report; bash -eu -c 'printf "%s %s\n" "$CARGO_BUILD_JOBS" "$NEXTEST_TEST_THREADS"'"#;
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
    // Parsing requires a numeric budget, including a detected finite zero.
    let (_, jobs, _) = numbers(&said);
    assert!(jobs >= 1, "{said}");
}

#[test]
fn the_plan_is_printed_before_the_gate_starts_its_stages() {
    let fixture = Fixture::new("gate");
    for file in ["check", "lib.sh", "test"] {
        fs::copy(
            root().join("bin").join(file),
            fixture.0.join("bin").join(file),
        )
        .unwrap();
    }
    // use_pinned_tools prepends HOME/.cargo/bin, so place tools there, not just on PATH.
    for tool in ["cargo", "cargo-deny", "cargo-nextest", "bun"] {
        fixture.executable(
            &format!(".cargo/bin/{tool}"),
            r#"case "$*" in
  'clippy --workspace '*) printf 'child workers: %s %s\n' "$CARGO_BUILD_JOBS" "$NEXTEST_TEST_THREADS"; exit 23 ;;
  'nextest run '*) printf 'test workers: %s %s\n' "$CARGO_BUILD_JOBS" "$NEXTEST_TEST_THREADS" ;;
esac"#,
        );
    }
    let run = |file| {
        Command::new("bash")
            .arg(fixture.0.join("bin").join(file))
            .env("HOME", &fixture.0)
            .env("GITHUB_ACTIONS", "true")
            .env("BMA_GATE_MEMORY_MIB", "2560")
            .env("BMA_GATE_CPUS", "16")
            .env_remove("CARGO_BUILD_JOBS")
            .env_remove("NEXTEST_TEST_THREADS")
            .output()
            .unwrap()
    };
    let out = run("check");
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(
        said.starts_with(
            "gate memory budget: 2560 MiB\ngate build jobs: 2\ngate test threads: 2\n→ format\n"
        ),
        "{said}"
    );
    assert!(said.contains("child workers: 2 2\n"), "{said}");
    let out = run("test");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "test workers: 2 2\n"
    );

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

/// An isolated proc/mount tree, also used to hold stand-in executables.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bma gate {name} {}", std::process::id()));
        fs::create_dir_all(dir.join("bin")).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn executable(&self, path: &str, content: &str) {
        self.write(
            path,
            &format!("#!/usr/bin/env bash\nset -euo pipefail\n{content}\n"),
        );
        fs::set_permissions(self.0.join(path), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn plan(&self, memory: &str, cpus: &str) -> (u32, u32, u32) {
        let out = Command::new("bash")
            .current_dir(root())
            .args([
                "-euo",
                "pipefail",
                "-c",
                "source bin/lib.sh; gate_plan_report \"$FIXTURE\"",
            ])
            .env("FIXTURE", &self.0)
            .env("BMA_GATE_MEMORY_MIB", memory)
            .env("BMA_GATE_CPUS", cpus)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        numbers(&String::from_utf8(out.stdout).unwrap())
    }

    fn mount(&self, kind: &str, mount_root: &str) {
        let mount = self
            .0
            .join("mount")
            .display()
            .to_string()
            .replace(' ', "\\040");
        self.write(
            "mountinfo",
            &format!("31 20 0:28 {mount_root} {mount} rw,nosuid - {kind} cgroup rw,memory\n"),
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nested_v2_caps_and_decimal_overrides_resolve_exactly() {
    let fixture = Fixture::new("v2");
    fixture.write("cgroup", "0::/tenant/gate\n");
    fixture.mount("cgroup2", "/");
    fixture.write("mount/memory.max", "max\n");
    fixture.write("mount/tenant/memory.max", "max\n");
    fixture.write("mount/tenant/gate/memory.max", "2684354560\n");
    assert_eq!(fixture.plan("", "16"), (2560, 2, 2));
    fixture.write("mount/tenant/gate/memory.max", "max\n");
    fixture.write("mount/tenant/memory.max", "2684354560\n");
    assert_eq!(fixture.plan("0", "16"), (2560, 2, 2));
    fixture.write("mount/tenant/gate/memory.max", "4294967296\n");
    for invalid in ["bad", "-1", "000", "99999999999999999999999999"] {
        assert_eq!(fixture.plan(invalid, "16"), (2560, 2, 2), "{invalid}");
    }
    assert_eq!(fixture.plan("02568", "016"), (2568, 2, 2));
    // A bind-mounted subtree has a non-root mountinfo root.
    fixture.mount("cgroup2", "/tenant");
    fixture.write("mount/memory.max", "2684354560\n");
    fixture.write("mount/gate/memory.max", "max\n");
    assert_eq!(fixture.plan("", "16"), (2560, 2, 2));
    fixture.write("mount/memory.max", "max\n");
    assert_eq!(fixture.plan("", "16"), (10240, 16, 16));
}

#[test]
fn zero_cgroup_caps_never_fall_back_to_the_default_budget() {
    for (kind, file, membership, unlimited) in [
        ("cgroup2", "memory.max", "0::/tenant/gate\n", "max\n"),
        (
            "cgroup",
            "memory.limit_in_bytes",
            "5:memory:/tenant/gate\n",
            "9223372036854771712\n",
        ),
    ] {
        let fixture = Fixture::new(kind);
        fixture.write("cgroup", membership);
        fixture.mount(kind, "/");
        for zero_at in ["tenant/gate/", "tenant/", ""] {
            for path in ["tenant/gate/", "tenant/", ""] {
                fixture.write(&format!("mount/{path}{file}"), unlimited);
            }
            fixture.write(&format!("mount/{zero_at}{file}"), "0\n");
            assert_eq!(fixture.plan("", "16"), (0, 1, 1), "{kind} {zero_at}");
            // Finite ancestors and descendants must not replace an already smaller zero cap.
            for path in ["tenant/gate/", "tenant/", ""] {
                if path != zero_at {
                    fixture.write(&format!("mount/{path}{file}"), "2684354560\n");
                }
            }
            assert_eq!(fixture.plan("", "16"), (0, 1, 1), "{kind} {zero_at}");
        }
    }
}

#[test]
fn nested_v1_caps_resolve_combined_controllers_and_mount_roots() {
    let fixture = Fixture::new("v1");
    fixture.write(
        "cgroup",
        "4:cpu,cpuacct:/other\n5:cpu,memory:/tenant/gate\n",
    );
    fixture.mount("cgroup", "/tenant");
    fixture.write("mount/memory.limit_in_bytes", "2684354560\n");
    fixture.write("mount/gate/memory.limit_in_bytes", "9223372036854771712\n");
    assert_eq!(fixture.plan("", "16"), (2560, 2, 2));
    fixture.write("mount/memory.limit_in_bytes", "9223372036854775807\n");
    fixture.write("mount/gate/memory.limit_in_bytes", "2147483648\n");
    assert_eq!(fixture.plan("", "16"), (2048, 1, 1));
}
