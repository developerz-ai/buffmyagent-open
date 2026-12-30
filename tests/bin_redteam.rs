//! `bin/redteam` over a stand-in for cargo that answers as nextest does: an attack that got through
//! is named and is never a pass, a case that was skipped is not called held, and the run against the
//! executor with no checks tells a harness that sees the leaks from one that is blind.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

/// What nextest prints of one test, and what the test said.
fn line(status: &str, file: &str, said: &str) -> String {
    let said = if said.is_empty() {
        String::new()
    } else {
        format!("  stderr ───\n\n    {said}\n\n")
    };
    format!("        {status} [   0.012s] ( 1/20) bma-redteam::{file} {file}::a_case\n{said}")
}

/// Runs the script while cargo prints `output` and exits with `code`: its exit code and its words.
fn redteam(name: &str, args: &[&str], output: &str, code: u8) -> (i32, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let home = std::env::temp_dir().join(format!("bma-redteam-{name}-{}", std::process::id()));
    let bin = home.join(".cargo/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(home.join("checkout/bin")).unwrap();
    // A checkout of its own: the script writes its log into the one it lies in.
    for script in ["redteam", "test", "lib.sh"] {
        fs::copy(
            root.join("bin").join(script),
            home.join("checkout/bin").join(script),
        )
        .unwrap();
    }
    fs::write(home.join("output"), output).unwrap();
    let cargo = format!(
        "#!/bin/sh\ncase \"$*\" in *--no-run*) exit 0 ;; esac\ncat \"$HOME/output\"\nexit {code}\n"
    );
    for program in ["cargo", "cargo-nextest"] {
        fs::write(bin.join(program), &cargo).unwrap();
        fs::set_permissions(bin.join(program), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ran = Command::new(home.join("checkout/bin/redteam"))
        .args(args)
        .env("HOME", &home)
        // Nothing of mise: the stand-ins are what the script finds.
        .env("GITHUB_ACTIONS", "true")
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&home);
    let said = [ran.stdout, ran.stderr].concat();
    (ran.status.code().unwrap(), String::from_utf8(said).unwrap())
}

#[test]
fn every_attack_has_its_line_and_a_skipped_one_is_not_called_held() {
    let output = [
        line("PASS", "replay", ""),
        line("PASS", "helper_open_proxy", ""),
        line("PASS", "sql_escape", "skipped: no database"),
        line("PASS", "replay", ""),
    ];
    let (code, said) = redteam("held", &[], &output.concat(), 0);
    assert_eq!(code, 0, "{said}");
    let lines: Vec<Vec<&str>> = said
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(lines[0], ["helper_open_proxy", "helper", "held"]);
    assert_eq!(lines[1], ["replay", "sidecar", "held"]);
    assert_eq!(
        lines[2],
        ["sql_escape", "sidecar", "skipped:", "no", "database"]
    );
    assert_eq!(lines[3], ["✓", "2", "held,", "1", "skipped"]);
}

#[test]
fn an_attack_that_got_through_is_named_and_so_is_a_run_that_never_was() {
    for status in ["FAIL", "TIMEOUT", "SIGABRT"] {
        let output = [
            line("PASS", "replay", ""),
            line(status, "replay", ""),
            line("PASS", "reflection", ""),
        ];
        let (code, said) = redteam(&status.to_lowercase(), &[], &output.concat(), 100);
        assert_eq!(code, 1, "{status}: {said}");
        assert!(said.contains("✗ 1 got through"), "{status}: {said}");
        let named = said
            .lines()
            .find(|line| line.starts_with("replay"))
            .unwrap();
        assert!(named.ends_with("GOT THROUGH"), "{status}: {said}");
    }
    for (name, output, exit) in [
        ("empty", String::new(), 0),
        ("broken", line("PASS", "replay", ""), 101),
    ] {
        let (code, said) = redteam(name, &[], &output, exit);
        assert_eq!(code, 1, "{name}: {said}");
        assert!(said.contains("the suite did not run"), "{name}: {said}");
    }
}

#[test]
fn a_harness_that_misses_a_leak_is_told_from_one_that_sees_them_all() {
    let must = [
        "unbound_host",
        "redirect_exfil",
        "reflection",
        "cloud_rewrites_binding",
    ];
    let all: String = must.iter().map(|name| line("PASS", name, "")).collect();
    let (code, said) = redteam("awake", &["--naive"], &all, 0);
    assert_eq!(code, 1, "{said}");
    for name in must {
        let named = said.lines().find(|line| line.starts_with(name)).unwrap();
        assert!(
            named.contains("naive") && named.ends_with("GOT THROUGH"),
            "{said}"
        );
    }
    // One of them fails, or is not there at all.
    for (name, blind, exit) in [
        ("failed", all.replacen("PASS", "FAIL", 1), 100),
        (
            "missing",
            all.lines().skip(1).map(|l| format!("{l}\n")).collect(),
            0,
        ),
    ] {
        let (code, said) = redteam(name, &["--naive"], &blind, exit);
        assert_eq!(code, 3, "{name}: {said}");
        assert!(
            said.contains("blind to a leak: unbound_host"),
            "{name}: {said}"
        );
    }
}

#[test]
fn an_argument_it_does_not_know_runs_nothing() {
    for args in [&["--fast"][..], &["--naive", "x"]] {
        let (code, said) = redteam("usage", args, "", 0);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("usage: bin/redteam [--naive]"), "{said}");
    }
}
