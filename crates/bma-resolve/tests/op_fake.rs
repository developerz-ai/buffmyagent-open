//! 1Password against a fake `op`: what the child gets (environment, argv, `HOME`), the deadline,
//! stderr, the exit mapping and the version pin. Unix only: the fakes are `/bin/sh` scripts.
#![cfg(unix)]
// A resolver crate's tests read the values it resolves; helpers outside #[test] unwrap too.
#![allow(clippy::disallowed_methods, clippy::unwrap_used)]

mod common;
mod fake_cli;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bma_resolve::{Cache, HelperKeyring, OpRegion, OpSource, Resolver, Source, locate, op::MAJOR};
use bma_types::Code;
use bma_vault::ExternalSource;
use fake_cli::{Dir, Refused, soon, token};

const SECRET: &str = "not-a-real-op-value";
const TOKEN: &str = "ops_not-a-real-service-token";

/// A fake `op` 2.30.0 whose `read` runs `body`.
fn fake_op(dir: &Dir, body: &str) -> OpSource {
    let script = dir.script(
        "op",
        &format!("if [ \"$1\" = \"--version\" ]; then echo 2.30.0; exit 0; fi\n{body}"),
    );
    let cli = locate(&[script], MAJOR, &dir.scratch()).unwrap();
    OpSource::new(cli, OpRegion::Com).unwrap()
}

/// Records argv, the environment (linux), the `HOME` listing, then prints the secret.
const RECORDING: &str = r#"printf '%s\n' "$@" > "$D/args"
/bin/cat /proc/$$/environ > "$D/env" 2>/dev/null
/bin/ls -ld "$HOME" > "$D/home"
printf '%s' 'not-a-real-op-value'"#;

#[test]
fn argv_is_the_rebuilt_reference_and_never_the_token() {
    let dir = Dir::new("op-argv");
    let op = fake_op(&dir, RECORDING);
    let value = op
        .fetch("agents/my%20item/login/password", &token(TOKEN), soon())
        .unwrap();
    assert_eq!(value.expose(), SECRET.as_bytes());
    let args = dir.read("args");
    assert_eq!(
        args.lines().collect::<Vec<_>>(),
        ["read", "--no-newline", "op://agents/my item/login/password"]
    );
    assert!(!args.contains(TOKEN));
    // HOME was a fresh 0700 directory, removed after the call.
    assert!(
        dir.read("home").starts_with("drwx------"),
        "{}",
        dir.read("home")
    );
    assert!(dir.scratch_is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn the_child_environment_holds_only_the_token_and_home() {
    let dir = Dir::new("op-env");
    let op = fake_op(&dir, RECORDING);
    op.fetch("agents/example/credential", &token(TOKEN), soon())
        .unwrap();
    let env = dir.read("env");
    let mut vars: Vec<&str> = env.split('\0').filter(|v| !v.is_empty()).collect();
    vars.sort_unstable();
    assert_eq!(vars.len(), 2, "{vars:?}");
    assert!(vars[0].starts_with("HOME="));
    assert_eq!(vars[1], format!("OP_SERVICE_ACCOUNT_TOKEN={TOKEN}"));
    assert!(!PathBuf::from(&vars[0]["HOME=".len()..]).exists());
}

#[test]
fn a_child_past_the_deadline_is_killed_and_reaped() {
    let dir = Dir::new("op-sleep");
    let op = fake_op(&dir, "echo $$ > \"$D/pid\"\nexec /bin/sleep 30");
    let started = Instant::now();
    let refused = op
        .fetch(
            "agents/example/credential",
            &token(TOKEN),
            Instant::now() + Duration::from_millis(400),
        )
        .refused();
    assert_eq!(refused, Code::SecretSourceUnavailable);
    assert!(started.elapsed() < Duration::from_secs(5));
    let pid = dir.read("pid").trim().to_owned();
    assert!(!pid.is_empty());
    // Reaped: a zombie keeps its /proc entry until its parent waits for it.
    #[cfg(target_os = "linux")]
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    assert!(dir.scratch_is_empty());
}

#[test]
fn a_secret_on_stderr_never_reaches_the_refusal() {
    let dir = Dir::new("op-stderr");
    let canary = "not-a-real-canary-7731";
    let op = fake_op(&dir, &format!("echo '{canary}' >&2\nexit 1"));
    let refused = op
        .fetch("agents/example/credential", &token(TOKEN), soon())
        .refused();
    assert_eq!(refused, Code::SecretSourceUnavailable);
    let shown = format!("{refused:?} {refused}");
    assert!(!shown.contains(canary));
    // The crate has no logger: nothing it could print holds stderr.
    assert!(!shown.contains("canary"));
}

#[test]
fn exit_states_map_to_codes() {
    let dir = Dir::new("op-exit");
    let missing = fake_op(
        &dir,
        "echo \"[ERROR] could not read secret: isn't an item in the vault\" >&2\nexit 1",
    );
    assert_eq!(
        missing
            .fetch("agents/example/credential", &token(TOKEN), soon())
            .refused(),
        Code::SecretNotFound
    );
    let dir = Dir::new("op-auth");
    let auth = fake_op(
        &dir,
        "echo '[ERROR] invalid service account token' >&2\nexit 1",
    );
    assert_eq!(
        auth.fetch("agents/example/credential", &token(TOKEN), soon())
            .refused(),
        Code::SecretSourceUnavailable
    );
    let dir = Dir::new("op-big");
    let big = fake_op(&dir, "/bin/dd if=/dev/zero bs=1024 count=80 2>/dev/null");
    assert_eq!(
        big.fetch("agents/example/credential", &token(TOKEN), soon())
            .refused(),
        Code::SecretSourceUnavailable
    );
    // A path outside the grammar never reaches the child.
    let dir = Dir::new("op-path");
    let op = fake_op(&dir, RECORDING);
    assert_eq!(
        op.fetch("agents/../x", &token(TOKEN), soon()).refused(),
        Code::SecretReferenceInvalid
    );
    assert!(dir.read("args").is_empty());
}

#[test]
fn only_an_absolute_op_2_is_located() {
    let dir = Dir::new("op-version");
    let one = dir.script("op1", "echo 1.12.4");
    let three = dir.script("op3", "echo 3.0.0");
    let two = dir.script("op2", "echo 2.30.0");
    let scratch = dir.scratch();
    assert_eq!(
        locate(std::slice::from_ref(&one), MAJOR, &scratch).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    assert_eq!(
        locate(std::slice::from_ref(&three), MAJOR, &scratch).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    assert_eq!(
        locate(&[PathBuf::from("op2")], MAJOR, &scratch).unwrap_err(),
        Code::SecretSourceUnavailable
    );
    let missing = dir.file("absent");
    let found = locate(&[missing, one.clone(), three, two.clone()], MAJOR, &scratch).unwrap();
    assert_eq!((found.path(), found.major()), (two.as_path(), 2));
    // A CLI located for another major is not taken as `op`.
    let v1 = locate(&[one], 1, &scratch).unwrap();
    assert_eq!(
        OpSource::new(v1, OpRegion::Com).unwrap_err(),
        Code::SecretSourceUnavailable
    );
}

#[test]
fn endpoints_are_the_region_sign_in_host() {
    let dir = Dir::new("op-endpoints");
    let script = dir.script("op", "echo 2.30.0");
    let cli = locate(&[script], MAJOR, &dir.scratch()).unwrap();
    for (region, host) in [
        (OpRegion::Com, "my.1password.com"),
        (OpRegion::Ca, "my.1password.ca"),
        (OpRegion::Eu, "my.1password.eu"),
    ] {
        let op = OpSource::new(cli.clone(), region).unwrap();
        assert_eq!(op.endpoints(), [(host.to_owned(), 443)]);
    }
}

#[test]
fn the_resolver_reads_op_with_the_adapter_token() {
    use common::flow::*;
    use common::*;
    let dir = Dir::new("op-flow");
    let op = fake_op(
        &dir,
        "/bin/cat /proc/$$/environ > \"$D/env\" 2>/dev/null\nprintf '%s' 'not-a-real-fetched-value'",
    );
    let world = World::new(Ok(FETCHED));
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
            &plain(value(common::TOKEN), "my.1password.com"),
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
    let resolved = resolver
        .resolve(&input(&reference, &[], &[], &items), &mut Cache::new())
        .unwrap();
    assert_eq!(resolved.secret.expose(), FETCHED);
    #[cfg(target_os = "linux")]
    assert!(dir.read("env").contains(&format!(
        "{}={}",
        "OP_SERVICE_ACCOUNT_TOKEN", "not-a-real-vendor-token"
    )));
}
