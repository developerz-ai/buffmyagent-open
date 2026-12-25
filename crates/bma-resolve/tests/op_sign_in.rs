//! 1Password's sign-in address and process group: a token that would sign in anywhere but the
//! region's host never reaches `op`, and nothing `op` starts outlives the deadline. Unix only:
//! the fakes are `/bin/sh` scripts.
#![cfg(unix)]
// A resolver crate's tests read the values it resolves; helpers outside #[test] unwrap too.
#![allow(clippy::disallowed_methods, clippy::unwrap_used)]

mod common;
mod fake_cli;

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use bma_resolve::{Cache, HelperKeyring, Resolver, Source};
use bma_types::Code;
use bma_vault::ExternalSource;
use fake_cli::{Dir, RECORDING, Refused, fake_op, op_token, ops_token, soon, token};

#[test]
fn a_token_whose_sign_in_host_is_not_the_regions_never_reaches_op() {
    let dir = Dir::new("op-sign-in");
    let op = fake_op(&dir, RECORDING);
    let path = "agents/example/credential";
    // Another host, another region, a host under ours, a port or a path: refused, no child.
    for address in [
        "attacker.example.com",
        "https://attacker.example.com",
        "my.1password.eu",
        "my.1password.com.example.com",
        "evil.my.1password.com",
        "my.1password.com:8443",
        "https://my.1password.com/x",
    ] {
        let refused = op
            .fetch(path, &token(&ops_token(address)), soon())
            .refused();
        assert_eq!(refused, Code::SecretBindingMismatch, "{address}");
    }
    // Not a service account token at all: unreadable, no child either.
    for text in [
        String::from("not-a-real-vendor-token"),
        String::from("ops_"),
        String::from("ops_***"),
        format!("ops_{}", &op_token()["ops_".len()..][..12]),
    ] {
        let refused = op.fetch(path, &token(&text), soon()).refused();
        assert_eq!(refused, Code::SecretFormatUnsupported, "{text}");
    }
    assert!(dir.read("args").is_empty(), "op ran");
    // The region's host, as a URL or in capitals, is the same host.
    for address in ["https://my.1password.com/", "MY.1Password.com"] {
        op.fetch(path, &token(&ops_token(address)), soon()).unwrap();
    }
}

#[test]
fn the_resolver_refuses_a_token_that_signs_in_elsewhere() {
    use common::flow::*;
    use common::*;
    let dir = Dir::new("op-flow-elsewhere");
    let op = fake_op(&dir, RECORDING);
    let world = World::new(Ok(FETCHED));
    // The adapter's binding admits the region host, but the token inside names another.
    let items = vec![
        sealed(
            ORG,
            item_id(2),
            &plain(
                external(ExternalSource::Op, "agents/example/credential", item_id(9)),
                "api.example.com",
            ),
            &world.helper,
        ),
        sealed(
            ORG,
            item_id(9),
            &plain(
                value(ops_token("attacker.example.com").as_bytes()),
                "*.1password.com",
            ),
            &world.helper,
        ),
    ];
    let keyring = HelperKeyring::new(&world.helper, &WRITERS);
    let resolver = Resolver {
        keyring: &keyring,
        op: Some(&op),
        bw: None,
        clock: &world.clock,
    };
    let reference = common::flow::op(item_id(2));
    let refused = resolver
        .resolve(&input(&reference, &[], &[], &items), &Cache::new())
        .err()
        .unwrap();
    assert_eq!(refused, Code::SecretBindingMismatch);
    assert!(dir.read("args").is_empty(), "op ran");
}

#[cfg(target_os = "linux")]
#[test]
fn past_the_deadline_the_whole_process_group_is_killed() {
    let dir = Dir::new("op-group");
    // The CLI starts a grandchild that would outlive it, then waits.
    let op = fake_op(
        &dir,
        "/bin/sleep 30 &\necho $! > \"$D/grandchild\"\nexec /bin/sleep 30",
    );
    let refused = op
        .fetch(
            "agents/example/credential",
            &token(&op_token()),
            Instant::now() + Duration::from_millis(400),
        )
        .refused();
    assert_eq!(refused, Code::SecretSourceUnavailable);
    let pid = dir.read("grandchild").trim().to_owned();
    assert!(!pid.is_empty());
    // Killed: gone, or a zombie waiting for init to reap it. Never still sleeping.
    assert!(
        !grandchild_alive(&pid),
        "the grandchild {pid} outlived the deadline"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_grandchild_holding_stdout_after_a_clean_exit_is_killed_and_the_answer_returns() {
    let dir = Dir::new("op-held-stdout");
    // The grandchild inherits stdout and keeps it open; the CLI answers and exits 0.
    let op = fake_op(
        &dir,
        "/bin/sleep 30 &\necho $! > \"$D/grandchild\"\nprintf '%s' 'not-a-real-op-value'",
    );
    let started = Instant::now();
    let value = op
        .fetch(
            "agents/example/credential",
            &token(&op_token()),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(value.expose(), b"not-a-real-op-value");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let pid = dir.read("grandchild").trim().to_owned();
    assert!(
        !grandchild_alive(&pid),
        "the grandchild {pid} outlived the call"
    );
}

/// Whether `pid` still runs 2 s from now: false at the first look that finds it dead. A killed
/// process is a zombie (`Z`), then dead (`X`), then gone, so no look after that one is asked.
#[cfg(target_os = "linux")]
fn grandchild_alive(pid: &str) -> bool {
    let runs = || {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            let state = stat.rsplit(')').next().unwrap_or("").trim_start();
            !state.starts_with(['Z', 'X', 'x'])
        })
    };
    let until = Instant::now() + Duration::from_secs(2);
    while runs() {
        if Instant::now() >= until {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}
