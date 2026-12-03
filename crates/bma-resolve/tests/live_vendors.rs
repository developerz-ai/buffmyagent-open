//! One read from each real vendor, when CI holds the tokens. Ignored by default; run with
//! `cargo test -p bma-resolve --test live_vendors -- --ignored`.
//!
//! | Variable | Holds |
//! |---|---|
//! | `BMA_TEST_OP_TOKEN` | A 1Password service account token for a test vault |
//! | `BMA_TEST_OP_REF` | `op://<vault>/<item>/<field>` of a known test secret |
//! | `BMA_TEST_OP_EXPECT` | Its value |
//! | `BMA_TEST_BWS_TOKEN` | A Bitwarden Secrets Manager machine account access token |
//! | `BMA_TEST_BW_REF` | `bw://<project-id>/<secret-name>/value` of a known test secret |
//! | `BMA_TEST_BW_EXPECT` | Its value |
//!
//! The CLIs are looked up in the usual install locations. Owner-blocked until the project has
//! vendor test accounts (docs/adapters.md).
#![cfg(unix)]
// A resolver crate's tests read the values it resolves.
#![allow(clippy::disallowed_methods, clippy::unwrap_used)]

mod fake_cli;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bma_broker::SecretBytes;
use bma_resolve::{BwRegion, BwSource, OpRegion, OpSource, Source, bw, locate, op};
use fake_cli::{Dir, TestClock};

const PLACES: &[&str] = &["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"];

fn candidates(name: &str) -> Vec<PathBuf> {
    PLACES
        .iter()
        .map(|dir| PathBuf::from(dir).join(name))
        .collect()
}

/// The three variables, or `None` with a line saying what is missing.
fn vars(names: [&str; 3]) -> Option<[String; 3]> {
    let values = names.map(|name| std::env::var(name).ok());
    if let [Some(a), Some(b), Some(c)] = values {
        return Some([a, b, c]);
    }
    eprintln!("skipped: set {} to run this live test", names.join(", "));
    None
}

fn read(source: &dyn Source, path: &str, token: &str) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let token = SecretBytes::new(token.as_bytes().to_vec());
    source
        .fetch(path, &token, deadline)
        .unwrap()
        .expose()
        .to_vec()
}

#[test]
#[ignore = "needs a 1Password service account (BMA_TEST_OP_*)"]
fn reads_a_known_secret_from_1password() {
    let Some([token, reference, expect]) =
        vars(["BMA_TEST_OP_TOKEN", "BMA_TEST_OP_REF", "BMA_TEST_OP_EXPECT"])
    else {
        return;
    };
    let dir = Dir::new("live-op");
    let cli = locate(&candidates("op"), op::MAJOR, &dir.scratch()).unwrap();
    let source = OpSource::new(cli, OpRegion::Com).unwrap();
    let path = reference.trim_start_matches("op://");
    assert_eq!(read(&source, path, &token), expect.as_bytes());
}

#[test]
#[ignore = "needs a Bitwarden machine account (BMA_TEST_BWS_TOKEN, BMA_TEST_BW_*)"]
fn reads_a_known_secret_from_bitwarden() {
    let Some([token, reference, expect]) = vars([
        "BMA_TEST_BWS_TOKEN",
        "BMA_TEST_BW_REF",
        "BMA_TEST_BW_EXPECT",
    ]) else {
        return;
    };
    let dir = Dir::new("live-bw");
    let cli = locate(&candidates("bws"), bw::MAJOR, &dir.scratch()).unwrap();
    let source = BwSource::new(cli, BwRegion::Us, TestClock::at(0)).unwrap();
    let path = reference.trim_start_matches("bw://");
    assert_eq!(read(&source, path, &token), expect.as_bytes());
}
