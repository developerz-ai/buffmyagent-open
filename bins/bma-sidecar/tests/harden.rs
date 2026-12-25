//! The built binary refuses to start where it must, with a message that says why, and the
//! probe judges reachability fail closed.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[cfg(unix)]
use bma_sidecar::Limits;
use bma_sidecar::config::ProbeConfig;
#[cfg(unix)]
use bma_sidecar::config::{Config, ConfigError};
use bma_sidecar::harden::{HardenError, refuse_database_env};
use bma_sidecar::probe::{self, Reach};
#[cfg(unix)]
use bma_sidecar::wiring::{self, OpError};
#[cfg(unix)]
use bma_types::Code;

const BIN: &str = env!("CARGO_BIN_EXE_bma-sidecar");
const TOKEN: &str = "test-token-test-token-test-token-test";

fn run(vars: &[(&str, &str)], args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn it_refuses_to_start_with_database_url_set() {
    let (code, stderr) = run(
        &[
            ("BROKER_APP_TOKEN", TOKEN),
            ("DATABASE_URL", "postgres://u:hunter2@db/x"),
        ],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("DATABASE_URL is set"), "{stderr}");
    assert!(stderr.contains("no database access"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "the value was printed");
}

#[test]
fn it_refuses_to_start_with_a_pg_variable_set() {
    let (code, stderr) = run(
        &[("BROKER_APP_TOKEN", TOKEN), ("PGPASSWORD", "hunter2")],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("PGPASSWORD is set"), "{stderr}");
    assert!(!stderr.contains("hunter2"));
}

#[test]
fn it_refuses_to_start_without_a_token_or_as_relay() {
    let (code, stderr) = run(&[], &[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("BROKER_APP_TOKEN is required"), "{stderr}");
    let (code, stderr) = run(&[("BROKER_APP_TOKEN", TOKEN), ("ROLE", "relay")], &[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("slice 24"), "{stderr}");
}

#[test]
fn the_database_rule_matches_names_only() {
    assert_eq!(refuse_database_env(["HOME", "PATH", "APG"]), Ok(()));
    assert_eq!(
        refuse_database_env(["HOME", "PGHOST"]),
        Err(HardenError::DatabaseVariable("PGHOST".into()))
    );
}

#[cfg(unix)]
fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

// The sidecar ships as a Linux image: its scratch default (`/tmp`) and the paths below are Unix.
#[cfg(unix)]
#[test]
fn config_takes_the_tokens_out_and_checks_every_value() {
    let mut env = vars(&[
        ("BROKER_APP_TOKEN", TOKEN),
        ("BROKER_DENY_CIDRS", "10.0.0.0/8, fd00::/8"),
    ]);
    let config = Config::from_vars(&mut env).unwrap();
    assert!(
        !env.contains_key("BROKER_APP_TOKEN"),
        "the token stays in the map"
    );
    assert_eq!(
        (config.port, config.metrics_port, config.deny.len()),
        (8443, 9090, 2)
    );
    assert!(config.tokens.admits(TOKEN.as_bytes()));
    assert_eq!(config.scratch, Path::new("/tmp"));
    assert_eq!(config.limits, Limits::default());
    assert_eq!(config.limits.max_in_flight, 256);
    assert_eq!(config.limits.max_body_bytes_in_flight, 512 * 1024 * 1024);
    let set = Config::from_vars(&mut vars(&[
        ("BROKER_APP_TOKEN", TOKEN),
        ("BROKER_SCRATCH_DIR", "/scratch"),
    ]))
    .unwrap();
    assert_eq!(set.scratch, Path::new("/scratch"));
    let busy = Config::from_vars(&mut vars(&[
        ("BROKER_APP_TOKEN", TOKEN),
        ("BROKER_MAX_IN_FLIGHT", "8"),
    ]))
    .unwrap();
    assert_eq!(busy.limits.max_in_flight, 8);
    let edges = Config::from_vars(&mut vars(&[
        ("BROKER_APP_TOKEN", TOKEN),
        ("BROKER_MAX_IN_FLIGHT", "65536"),
        ("BROKER_MAX_BODY_BYTES_IN_FLIGHT", "41943040"),
    ]))
    .unwrap();
    assert_eq!(
        (
            edges.limits.max_in_flight,
            edges.limits.max_body_bytes_in_flight
        ),
        (65_536, 41_943_040)
    );
    assert_eq!(format!("{:?}", config.tokens), "AppTokens(..)");
    let cases: &[(&[(&str, &str)], ConfigError)] = &[
        (
            &[("BROKER_APP_TOKEN", "short")],
            ConfigError::ShortToken("BROKER_APP_TOKEN"),
        ),
        (
            &[("BROKER_APP_TOKEN", TOKEN), ("PORT", "0")],
            ConfigError::BadPort("PORT"),
        ),
        (
            &[
                ("BROKER_APP_TOKEN", TOKEN),
                ("BROKER_DENY_CIDRS", "10.0.0.0/33"),
            ],
            ConfigError::BadCidr,
        ),
        (
            &[("BROKER_APP_TOKEN", TOKEN), ("ROLE", "web")],
            ConfigError::UnknownRole,
        ),
        (
            &[("BROKER_APP_TOKEN", TOKEN), ("BROKER_SCRATCH_DIR", "tmp")],
            ConfigError::BadScratch,
        ),
        (
            &[("BROKER_APP_TOKEN", TOKEN), ("BROKER_MAX_IN_FLIGHT", "0")],
            ConfigError::BadInFlight,
        ),
        (
            &[
                ("BROKER_APP_TOKEN", TOKEN),
                ("BROKER_MAX_IN_FLIGHT", "65537"),
            ],
            ConfigError::BadInFlight,
        ),
        (
            &[
                ("BROKER_APP_TOKEN", TOKEN),
                ("BROKER_MAX_IN_FLIGHT", "18446744073709551615"),
            ],
            ConfigError::BadInFlight,
        ),
        (
            &[
                ("BROKER_APP_TOKEN", TOKEN),
                // Under one 40 MiB body: a body at the limit could never be read.
                ("BROKER_MAX_BODY_BYTES_IN_FLIGHT", "41943039"),
            ],
            ConfigError::BadBodyBudget,
        ),
        (
            &[
                ("BROKER_APP_TOKEN", TOKEN),
                ("BROKER_MAX_BODY_BYTES_IN_FLIGHT", "68719476737"),
            ],
            ConfigError::BadBodyBudget,
        ),
    ];
    for (pairs, expected) in cases {
        assert_eq!(Config::from_vars(&mut vars(pairs)).unwrap_err(), *expected);
    }
    assert!(ProbeConfig::from_vars(&vars(&[])).is_err());
    assert!(ProbeConfig::from_vars(&vars(&[("BROKER_PROBE_TARGETS", "db")])).is_err());
}

#[tokio::test]
async fn the_probe_fails_closed() {
    let open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_addr = open.local_addr().unwrap().to_string();
    // Bound and never listening, held for the whole test: a connect is refused, and no other
    // process can take the port meanwhile (a port bound and released could be reused).
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed = held.local_addr().unwrap().to_string();
    let timeout = Duration::from_millis(500);
    assert_eq!(probe::reach(&open_addr, timeout).await, Reach::Connected);
    assert_eq!(probe::reach(&closed, timeout).await, Reach::Blocked);
    assert_eq!(
        probe::reach("no-such-host.invalid:80", timeout).await,
        Reach::Unresolved
    );
    let judge = |targets: &[&str], relay: Option<&str>| ProbeConfig {
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        relay: relay.map(str::to_owned),
    };
    let passed = |config| async move { probe::run(&config, timeout).await.passed() };
    assert!(passed(judge(&[&closed], None)).await);
    assert!(passed(judge(&[&closed], Some(&open_addr))).await);
    assert!(!passed(judge(&[&closed, &open_addr], None)).await);
    assert!(!passed(judge(&[&closed], Some(&closed))).await);
    assert!(!passed(judge(&["no-such-host.invalid:80"], None)).await);
}

// No vendor CLI is started on Windows: `locate` refuses there, whatever the file.
#[cfg(unix)]
#[test]
fn op_refuses_to_start_without_a_writable_scratch_dir() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sidecar-op");
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("no-such-dir");
    // No op in the image: the scratch directory is not needed.
    assert!(matches!(
        wiring::op_source(&dir.join("no-op"), &missing),
        Ok(None)
    ));
    // An op that is not op 2.x.
    let op = dir.join("op");
    std::fs::write(&op, b"not op").unwrap();
    assert_eq!(
        wiring::op_source(&op, &missing).err(),
        Some(OpError::ScratchNotWritable(missing.clone()))
    );
    assert_eq!(
        wiring::op_source(&op, &dir).err(),
        Some(OpError::Unusable(Code::SecretSourceUnavailable))
    );
    let said = OpError::ScratchNotWritable(missing).to_string();
    assert!(
        said.contains("BROKER_SCRATCH_DIR") && said.contains("emptyDir"),
        "{said}"
    );
}
