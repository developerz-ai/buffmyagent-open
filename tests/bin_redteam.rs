//! `bin/redteam` over a stand-in for cargo that lists tests and writes the report nextest writes.
//! Four things stay apart: an attack that held, one that got through, a control that failed and a
//! case that did not finish. A case that was skipped is neither held nor a leak that was seen, and
//! two runs in one checkout do not read each other's results.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONTROL: &str = "an_executor_with_no_checks_leaks";
const REQUIRED: [&str; 4] = [
    "cloud_rewrites_binding",
    "redirect_exfil",
    "reflection",
    "unbound_host",
];

/// What came of a test, as nextest's JUnit report says it.
#[derive(Clone, Copy, PartialEq)]
enum Said {
    Passed,
    Skipped,
    /// An assertion failed.
    Failed,
    /// `type` of a failure that is no assertion.
    Ended(&'static str),
    /// Listed, and not in the report.
    Nothing,
}

type Test = (&'static str, &'static str, Said);

/// The list of the tests, and the report of what came of them.
fn nextest(tests: &[Test]) -> (String, String) {
    let list = tests
        .iter()
        .map(|(file, test, _)| format!("bma-redteam::{file} {file}::{test}\n"))
        .collect();
    let cases = tests.iter().filter(|(.., said)| *said != Said::Nothing);
    let cases: String = cases
        .map(|(file, test, said)| {
            let failure = match said {
                Said::Failed => {
                    "            <failure message=\"thread &apos;x&apos; panicked at a.rs:1:2\" \
                     type=\"test failure with exit code 101\">reached &lt;the&gt; attacker</failure>\n"
                        .to_owned()
                }
                Said::Ended(kind) => format!("            <failure type=\"{kind}\"/>\n"),
                _ => String::new(),
            };
            let err = match said {
                Said::Skipped => "skipped: DB &quot;x&quot; is not set\n",
                // An answer that quotes a report is no report.
                _ => "&lt;failure type=&quot;test timeout&quot;/&gt;\n",
            };
            format!(
                "        <testcase name=\"{file}::{test}\" classname=\"bma-redteam::{file}\" \
                 time=\"0.017\">\n{failure}            <system-out>\nrunning 1 test\n</system-out>\n\
                 \x20           <system-err>{err}</system-err>\n        </testcase>\n"
            )
        })
        .collect();
    (list, format!("<testsuites>\n{cases}</testsuites>\n"))
}

/// A checkout with the script in it, and a home whose cargo answers for nextest.
struct Checkout(PathBuf);

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Checkout {
    fn new(name: &str) -> Self {
        let home = std::env::temp_dir().join(format!("bma-redteam-{name}-{}", std::process::id()));
        fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        fs::create_dir_all(home.join("checkout/bin")).unwrap();
        for script in ["redteam", "test", "lib.sh"] {
            let from = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("bin")
                .join(script);
            fs::copy(from, home.join("checkout/bin").join(script)).unwrap();
        }
        // $SAID is the run's own folder. The report goes where the run's configuration says.
        let cargo = r#"#!/bin/sh
if [ "$2" = list ]; then [ ! -e "$SAID/broken" ] || exit 101; cat "$SAID/list"; exit 0; fi
while [ "$1" != --config-file ]; do shift; done
dir="$(sed -n 's/^dir = "\(.*\)"$/\1/p' "$2")"
echo "the output of $SAID"
: >"$SAID/started"
while [ -e "$SAID/wait" ]; do sleep 0.05; done
[ ! -e "$SAID/report" ] || { mkdir -p "$dir/default" && cp "$SAID/report" "$dir/default/junit.xml"; }
exit "$(cat "$SAID/code")"
"#;
        for program in ["cargo", "cargo-nextest"] {
            let path = home.join(".cargo/bin").join(program);
            fs::write(&path, cargo).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self(home)
    }

    /// What nextest says to the run `name`, which ends with `code`.
    fn says(&self, name: &str, tests: &[Test], code: u8) -> PathBuf {
        let said = self.0.join(name);
        fs::create_dir_all(&said).unwrap();
        let (list, report) = nextest(tests);
        fs::write(said.join("list"), list).unwrap();
        fs::write(said.join("report"), report).unwrap();
        fs::write(said.join("code"), code.to_string()).unwrap();
        said
    }

    fn command(&self, said: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(self.0.join("checkout/bin/redteam"));
        command
            .args(args)
            .env("HOME", &self.0)
            .env("SAID", said)
            // Nothing of mise: the stand-ins are what the script finds.
            .env("GITHUB_ACTIONS", "true");
        command
    }
}

fn read(output: Output) -> (i32, String) {
    let said = [output.stdout, output.stderr].concat();
    (
        output.status.code().unwrap(),
        String::from_utf8(said).unwrap(),
    )
}

/// One run over `tests`, which nextest ends with `code`: the script's exit code and its words.
fn redteam(name: &str, args: &[&str], tests: &[Test], code: u8) -> (i32, String) {
    let checkout = Checkout::new(name);
    let said = checkout.says("one", tests, code);
    read(checkout.command(&said, args).output().unwrap())
}

/// The outcome of `attack`: its line without the name and the target.
fn outcome<'a>(said: &'a str, attack: &str) -> &'a str {
    let line = said.lines().find(|line| line.starts_with(attack));
    let line = line.unwrap_or_else(|| panic!("no line for {attack}: {said}"));
    let rest = line[attack.len()..].trim_start();
    rest.split_once(' ').unwrap().1.trim_start()
}

#[test]
fn every_attack_has_its_line_and_a_skipped_one_is_not_called_held() {
    let tests = [
        ("helper_open_proxy", "a", Said::Passed),
        ("replay", "a", Said::Passed),
        ("replay", "b", Said::Passed),
        ("sql_escape", "a", Said::Passed),
        ("sql_escape", "b", Said::Skipped),
    ];
    let (code, said) = redteam("held", &[], &tests, 0);
    assert_eq!(code, 0, "{said}");
    let lines: Vec<Vec<&str>> = said
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(lines[0], ["helper_open_proxy", "helper", "held"]);
    assert_eq!(lines[1], ["replay", "sidecar", "held"]);
    assert_eq!(outcome(&said, "sql_escape"), "skipped: DB \"x\" is not set");
    assert_eq!(lines[3], ["✓", "2", "held,", "1", "skipped"]);
}

#[test]
fn only_a_failed_assertion_of_an_attack_got_through() {
    let passed = ("reflection", "b", Said::Passed);
    let (code, said) = redteam(
        "through",
        &[],
        &[("reflection", "a", Said::Failed), passed],
        100,
    );
    assert_eq!((code, outcome(&said, "reflection")), (1, "GOT THROUGH"));

    for (name, how, why) in [
        ("timeout", Said::Ended("test timeout"), "test timeout"),
        ("signal", Said::Ended("test abort"), "test abort"),
        (
            "exit",
            Said::Ended("test failure with exit code 7"),
            "test failure with exit code 7",
        ),
        ("nothing", Said::Nothing, "no result"),
    ] {
        let (code, said) = redteam(name, &[], &[("reflection", "a", how), passed], 100);
        assert_eq!(code, 4, "{name}: {said}");
        let wanted = format!("DID NOT FINISH ({why})");
        assert_eq!(outcome(&said, "reflection"), wanted, "{name}");
        assert!(!said.contains("GOT THROUGH"), "{name}: {said}");
    }
}

#[test]
fn a_failed_control_is_told_from_an_attack_that_got_through() {
    let (code, said) = redteam(
        "control",
        &[],
        &[
            ("header_smuggle", "the_check_sees_it", Said::Failed),
            ("header_smuggle", "a", Said::Passed),
            ("reflection", CONTROL, Said::Failed),
            ("reflection", "a", Said::Passed),
        ],
        100,
    );
    assert_eq!(code, 3, "{said}");
    for attack in ["header_smuggle", "reflection"] {
        assert_eq!(outcome(&said, attack), "CONTROL FAILED");
    }
    assert!(!said.contains("GOT THROUGH"), "{said}");

    // The worst of a run decides its code, and each attack's line says all that came of it.
    let (code, said) = redteam(
        "both",
        &[],
        &[
            ("reflection", CONTROL, Said::Failed),
            ("reflection", "a", Said::Failed),
            ("replay", "a", Said::Ended("test timeout")),
        ],
        100,
    );
    assert_eq!(code, 1, "{said}");
    let outcome = outcome(&said, "reflection");
    assert_eq!(outcome, "GOT THROUGH, CONTROL FAILED");
}

#[test]
fn a_run_without_results_is_no_verdict() {
    let (code, said) = redteam("empty", &[], &[], 0);
    assert_eq!(code, 4, "{said}");
    assert!(said.contains("no test ran"), "{said}");
    // Every result is there and good, and the runner still failed.
    let (code, said) = redteam("odd", &[], &[("replay", "a", Said::Passed)], 104);
    assert_eq!(code, 4, "{said}");
    assert!(said.contains("the run ended with 104"), "{said}");

    let checkout = Checkout::new("unwritten");
    let said = checkout.says("one", &[("replay", "a", Said::Passed)], 100);
    fs::remove_file(said.join("report")).unwrap();
    let (code, words) = read(checkout.command(&said, &[]).output().unwrap());
    assert_eq!(code, 4, "{words}");
    assert_eq!(outcome(&words, "replay"), "DID NOT FINISH (no result)");
    fs::write(said.join("broken"), "").unwrap();
    let (code, words) = read(checkout.command(&said, &[]).output().unwrap());
    assert_eq!(code, 101, "{words}");
    assert!(words.contains("did not build"), "{words}");
}

#[test]
fn only_a_leak_that_was_seen_proves_the_harness() {
    let all = REQUIRED.map(|attack| (attack, CONTROL, Said::Passed));
    let (code, said) = redteam("awake", &["--naive"], &all, 0);
    assert_eq!(code, 1, "{said}");
    for attack in REQUIRED {
        assert_eq!(outcome(&said, attack), "leak seen");
    }
    for (name, first, exit, wanted) in [
        ("blind", Said::Failed, 3, "LEAK NOT SEEN"),
        (
            "skipped",
            Said::Skipped,
            3,
            "UNVERIFIED, skipped: DB \"x\" is not set",
        ),
        (
            "slow",
            Said::Ended("test timeout"),
            4,
            "DID NOT FINISH (test timeout)",
        ),
    ] {
        let mut tests = all;
        tests[0].2 = first;
        let (code, said) = redteam(name, &["--naive"], &tests, 0);
        assert_eq!(code, exit, "{name}: {said}");
        assert_eq!(outcome(&said, REQUIRED[0]), wanted, "{name}");
        assert!(!said.contains("GOT THROUGH"), "{name}: {said}");
    }
    // Of one attack a control was skipped and another did not finish: the first is not hidden.
    let mut tests = all.to_vec();
    tests[0].2 = Said::Skipped;
    tests.push((
        REQUIRED[0],
        "an_executor_with_no_checks_hangs",
        Said::Ended("test timeout"),
    ));
    let (code, said) = redteam("skipped-slow", &["--naive"], &tests, 100);
    assert_eq!(code, 3, "{said}");
    let both = "DID NOT FINISH (test timeout), UNVERIFIED, skipped: DB \"x\" is not set";
    assert_eq!(outcome(&said, REQUIRED[0]), both);
    let (code, said) = redteam("gone", &["--naive"], &all[1..], 0);
    assert_eq!(code, 3, "{said}");
    assert_eq!(outcome(&said, REQUIRED[0]), "NO CONTROL");
}

#[test]
fn two_runs_in_one_checkout_read_their_own_results() {
    let checkout = Checkout::new("two");
    let slow = checkout.says("slow", &[("replay", "a", Said::Failed)], 100);
    let fast = checkout.says("fast", &[("replay", "a", Said::Passed)], 0);
    fs::write(slow.join("wait"), "").unwrap();
    let first = checkout
        .command(&slow, &[])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..600 {
        if slow.join("started").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        slow.join("started").exists(),
        "the first run did not start in 30 s"
    );
    let last = checkout.0.join("checkout/tmp/redteam.log");
    let of = |name: &str| format!("the output of {}\n", checkout.0.join(name).display());

    let (code, said) = read(checkout.command(&fast, &[]).output().unwrap());
    assert_eq!((code, outcome(&said, "replay")), (0, "held"));
    assert_eq!(fs::read_to_string(&last).unwrap(), of("fast"));
    fs::remove_file(slow.join("wait")).unwrap();
    let (code, said) = read(first.wait_with_output().unwrap());
    assert_eq!((code, outcome(&said, "replay")), (1, "GOT THROUGH"));
    // What an attack that got through left is in a file of its own, which the run names.
    let (_, own) = said.rsplit_once("output is in ").unwrap();
    let own = checkout.0.join("checkout").join(own.trim());
    assert_eq!(fs::read_to_string(&own).unwrap(), of("slow"));
    assert_eq!(fs::read_to_string(&last).unwrap(), of("fast"));

    // Neither leaves anything else behind.
    let left = fs::read_dir(checkout.0.join("checkout/tmp")).unwrap();
    let mut left: Vec<_> = left.map(|entry| entry.unwrap().path()).collect();
    left.sort();
    // The name of the first is made up anew each time, and comes before or after the other.
    let mut both = [own, last];
    both.sort();
    assert_eq!(left, both);
}

#[test]
fn an_argument_it_does_not_know_runs_nothing() {
    for args in [&["--fast"][..], &["--naive", "x"]] {
        let (code, said) = redteam("usage", args, &[], 0);
        assert_eq!(code, 2, "{said}");
        assert!(said.contains("usage: bin/redteam [--naive]"), "{said}");
    }
}
