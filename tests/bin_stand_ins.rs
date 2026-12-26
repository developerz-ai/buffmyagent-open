//! `bin/sidecar-smoke` and `bin/probe-kind` over stand-ins for the programs they call, which
//! answer like a sound image and a cluster that is there. What a script searches writes on for a
//! megabyte after the hit: a reader that goes at the first hit ends its producer, and pipefail
//! then reported the hit as none.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const LONG: &str = "seq 1 200000";

const DOCKER: &str = r#"
case "$*" in
  *'{{.Config.User}}'*) echo 65532 ;;
  *'/op '*) echo 2.30.0 ;;
  'create '*) echo c0 ;;
  'cp c0:/usr/local/bin/bma-sidecar '*) printf '%s\n' "$BINARY" >"$3" ;;
  'run -d '*) printf '%s\n' "$@" | sed -n 's/^BROKER_APP_TOKEN=//p' >"$STAND_INS/token"; echo c1 ;;
  'port '*8443*) echo 127.0.0.1:8443 ;;
  'port '*) echo 127.0.0.1:9090 ;;
  'top '*) printf 'PID UID\n1 65532\n' ;;
  'logs '*) eval "$LOG" ;;
  *BROKER_LISTEN=*) echo 'BROKER_LISTEN beyond this machine'; exit 2 ;;
  *DATABASE_URL=*) echo 'DATABASE_URL is set'; exit 2 ;;
  'run --rm --read-only '*) echo BROKER_SCRATCH_DIR; exit 2 ;;
  'run --rm --entrypoint '*) exit 1 ;;
esac
"#;

const CURL: &str = r#"
case "$*" in
  *--cert*exec) printf 'X_BROKER_UNAUTHORIZED 401' ;;
  *--cert* | *%{http_code}*) printf 200 ;;
  *--cacert*) exit 56 ;;
  *) eval "$PLAIN" ;;
esac
"#;

/// Draws nothing: the two files each call names are there afterwards.
const OPENSSL: &str = r#"
while [ "$#" -gt 0 ]; do
  case "$1" in -keyout | -out) : >"$2" ;; esac
  shift
done
"#;

/// A folder with the stand-ins, removed when the test ends.
struct StandIns(PathBuf);

impl StandIns {
    fn new(name: &str, programs: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("bma-bin-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for (program, body) in programs {
            let path = dir.join(program);
            fs::write(&path, format!("#!/usr/bin/env bash\n{body}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self(dir)
    }

    /// Runs a script of `bin/` over the stand-ins: whether it passed, and what it said.
    fn run(&self, script: &str, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
        let path = std::env::var("PATH").unwrap();
        let ran = Command::new(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("bin")
                .join(script),
        )
        .args(args)
        .env("PATH", format!("{}:{path}", self.0.display()))
        .env("STAND_INS", &self.0)
        .envs(env.iter().copied())
        .output()
        .unwrap();
        let said = [ran.stdout, ran.stderr].concat();
        (ran.status.success(), String::from_utf8(said).unwrap())
    }
}

impl Drop for StandIns {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the program of a release holds, among all else.
const AUTHORITIES: &str = "ISRG Root X1 DigiCert Global Root G2 GTS Root R1 Amazon Root CA 1";

fn smoke(name: &str, log: &str, plain: &str) -> (bool, String) {
    smoke_of(name, AUTHORITIES, log, plain)
}

fn smoke_of(name: &str, binary: &str, log: &str, plain: &str) -> (bool, String) {
    let programs = [("docker", DOCKER), ("curl", CURL), ("openssl", OPENSSL)];
    StandIns::new(name, &programs).run(
        "sidecar-smoke",
        &["--image", "sound"],
        &[("BINARY", binary), ("LOG", log), ("PLAIN", plain)],
    )
}

#[test]
fn a_sound_image_with_a_long_log_passes_the_smoke() {
    let (passed, said) = smoke("sound", LONG, "exit 52");
    assert!(passed, "{said}");
}

#[test]
fn a_program_built_for_tests_fails_the_smoke() {
    // The sentence itself: tests/workspace_policy.rs holds it to the source of the fake.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = fs::read_to_string(root.join("bin/sidecar-smoke")).unwrap();
    let mark = script.split_once("if holds '").unwrap().1;
    let fake = format!("{AUTHORITIES} {}", mark.split_once('\'').unwrap().0);
    for (name, binary, why) in [
        (
            "authority",
            "An authority of a test",
            "does not know the public authority ISRG Root X1",
        ),
        ("fake", fake.as_str(), "holds the fake key service"),
    ] {
        let (passed, said) = smoke_of(name, binary, LONG, "exit 52");
        assert!(!passed && said.contains(why), "{said}");
    }
}

#[test]
fn a_token_in_the_log_fails_the_smoke_however_much_the_log_says_after_it() {
    let log = format!("cat \"$STAND_INS/token\"; {LONG}");
    let (passed, said) = smoke("token", &log, "exit 52");
    assert!(
        !passed && said.contains("FAIL the token is in the log"),
        "{said}"
    );
}

#[test]
fn a_log_that_cannot_be_read_fails_the_smoke() {
    let (passed, said) = smoke("unread", "exit 1", "exit 52");
    assert!(
        !passed && said.contains("FAIL the log cannot be read"),
        "{said}"
    );
}

#[test]
fn an_answer_over_plain_http_fails_the_smoke_however_long_it_is() {
    let plain = format!("echo '{{\"status\":\"ok\"}}'; {LONG}");
    let (passed, said) = smoke("plain", LONG, &plain);
    assert!(
        !passed && said.contains("FAIL plain HTTP got an answer"),
        "{said}"
    );
}

#[test]
fn a_cluster_that_is_there_is_not_made_again_however_many_follow_it() {
    let kind = format!(
        "case \"$1 $2\" in\n  'get clusters') echo bma-probe; {LONG} ;;\n  'create cluster') echo made-again ;;\nesac\n"
    );
    // kubectl stops the script right after: the cluster is all this test is about.
    let programs = [
        ("docker", ""),
        ("kind", kind.as_str()),
        ("kubectl", "echo stopped; exit 1"),
    ];
    let (_, said) = StandIns::new("kind", &programs).run("probe-kind", &[], &[]);
    assert!(
        said.contains("stopped") && !said.contains("made-again"),
        "{said}"
    );
}
