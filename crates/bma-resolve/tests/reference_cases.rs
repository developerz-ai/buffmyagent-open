//! The reference grammar: three schemes, nothing else, and no refusal that echoes its input.
#![cfg(test)]

use bma_resolve::{BwField, Reference};
use bma_types::Code;

#[test]
fn malformed_references_are_refused() {
    for bad in [
        "bma://../x",
        "op://a/b",
        "op://a/b/c/d/e",
        "bw://p/s/password",
        "BMA://x",
        "bma://x?version=2",
        "op://a/b/c?x=1",
        "op://a/b/c#f",
        "bma://",
        "bma://-x",
        "bma://Upper",
        "bma://a_b",
        &format!("bma://{}", "a".repeat(64)),
        "op://a//c",
        "op://a/b%2Fc/d",
        "op://a/b/%",
        "op://a/b/%zz",
        "op://a/../c",
        "op://a/%2e%2e/c",
        "op://a/b/c%00",
        "op://a/b/c\n",
        &format!("op://{}/b/c", "v".repeat(129)),
        "bw://p/s",
        "bw://p/s/value/x",
        "https://example.com/x",
        "",
    ] {
        assert_eq!(
            bad.parse::<Reference>(),
            Err(Code::SecretReferenceInvalid),
            "{bad:?}"
        );
    }
}

#[test]
fn well_formed_references_parse() {
    assert_eq!(
        "bma://stripe-live".parse(),
        Ok(Reference::Bma {
            name: "stripe-live".into()
        })
    );
    assert_eq!(
        "op://Agents/Example API/credential".parse(),
        Ok(Reference::Op {
            vault: "Agents".into(),
            item: "Example API".into(),
            section: None,
            field: "credential".into()
        })
    );
    assert_eq!(
        "op://Agents/Example%20API/Login/password".parse(),
        Ok(Reference::Op {
            vault: "Agents".into(),
            item: "Example API".into(),
            section: Some("Login".into()),
            field: "password".into(),
        })
    );
    // Decoded once: %2525 is the text %25, which then holds a percent sign and is refused.
    assert_eq!(
        "op://a/b/%2525".parse::<Reference>(),
        Err(Code::SecretReferenceInvalid)
    );
    assert_eq!(
        "bw://agents/deploy-key/note".parse(),
        Ok(Reference::Bw {
            project: "agents".into(),
            secret: "deploy-key".into(),
            field: BwField::Note
        })
    );
    let longest = format!("op://{}/b/c", "v".repeat(128));
    assert!(longest.parse::<Reference>().is_ok());
}

#[test]
fn debug_never_prints_the_path() {
    let reference: Reference = "op://Private/payroll-db/password".parse().unwrap();
    let printed = format!("{reference:?}");
    assert_eq!(printed, "Reference(op://[path])");
}
