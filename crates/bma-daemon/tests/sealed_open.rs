//! Messages sealed to a helper open only for its org, its helper id and their purpose.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_daemon::sealed::{For, RUN_TOKEN_CTX, open, open_run_token, seal};
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::hpke::{Decapsulator, KeyPair};

const ORG: &str = "0192f0c0-1111-7000-8000-00000000000a";

fn to(org: &'static str, helper: &'static str, ctx: &'static str) -> For<'static> {
    For { ctx, org, helper }
}

#[test]
fn a_run_token_opens_for_its_helper_only() {
    let vault = KeyPair::generate(&mut OsRandom).unwrap();
    let other = KeyPair::generate(&mut OsRandom).unwrap();
    let token = format!("bma_agent_{}", "x".repeat(20));
    let sealed = seal(
        vault.public_key(),
        to(ORG, "hlp_1", RUN_TOKEN_CTX),
        token.as_bytes(),
        &mut OsRandom,
    )
    .unwrap();
    let opened = open_run_token(&vault, ORG, "hlp_1", &sealed).unwrap();
    assert_eq!(format!("{opened:?}"), "RunToken(<redacted>)");
    assert_eq!(opened.bearer().reveal(), token);

    let refused = Some(Code::SecretDecryptFailed);
    assert_eq!(
        open_run_token(
            &vault,
            "0192f0c0-1111-7000-8000-00000000000b",
            "hlp_1",
            &sealed
        )
        .err()
        .map(|_| Code::SecretDecryptFailed),
        refused
    );
    assert!(open_run_token(&vault, ORG, "hlp_2", &sealed).is_err());
    assert!(open_run_token(&other, ORG, "hlp_1", &sealed).is_err());
    assert!(open(&vault, to(ORG, "hlp_1", "bma-helper/v1/other"), &sealed).is_err());
    let mut changed = sealed.clone();
    changed.ct.replace_range(
        0..1,
        if changed.ct.starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    assert!(open(&vault, to(ORG, "hlp_1", RUN_TOKEN_CTX), &changed).is_err());
}

#[test]
fn a_sealed_value_that_is_not_a_token_is_refused() {
    let vault = KeyPair::generate(&mut OsRandom).unwrap();
    for bad in [&b""[..], b"has space", b"\x00\x01"] {
        let sealed = seal(
            vault.public_key(),
            to(ORG, "h", RUN_TOKEN_CTX),
            bad,
            &mut OsRandom,
        )
        .unwrap();
        assert!(open_run_token(&vault, ORG, "h", &sealed).is_err());
    }
}
