//! What may be sealed under signed gates: a class must be able to match the secret, and a secret
//! under signed gates is never one that may be released to an extension.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::testing::{Approver, KEY_ID, World, address, gate_change, plain};
use bma_managed::{Refused, RegateRequest, SealRequest, UNREACHABLE_CLASS};
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn unreachable() -> Refused {
    Refused {
        code: Code::SecretValueInvalid,
        cause: Some(UNREACHABLE_CLASS),
    }
}

/// "Require my phone for dangerous calls" with the class `payment` on a key tagged `stripe`:
/// the built-in payment rule keys on the tag `payments`, so no call would ever ask for a proof.
/// It used to seal, and every charge ran ungated.
#[test]
fn a_class_that_can_never_match_the_secret_is_refused_at_seal_with_its_cause() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let phone = Approver::new(1);
    let at = address(1, 7, 1);
    let count = |prefix: &str| world.a.keys.list(prefix).unwrap().len();
    for class in ["payment", "production_deploy"] {
        let mut entered = plain(VALUE, world.clock.now());
        entered.tags = vec!["stripe".into()];
        entered.signed_gates = Some(phone.gates(&[class, "destroy_data"]));
        let entry = world.entry(at, &entered);
        let refused = world.a.vault.seal(&SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &entry,
        });
        assert_eq!(refused.unwrap_err(), unreachable(), "{class}");
    }
    // Nothing was written and no entry was spent.
    assert_eq!((count("dk/"), count("consumed/")), (0, 0));
    // With its tag, with a class that needs none, or with a class of a later build: sealed.
    let cases: [(&[&str], &[&str]); 4] = [
        (&["payments"], &["payment"]),
        (&["production"], &["production_deploy", "destroy_data"]),
        (&["stripe"], &["destroy_data"]),
        (&["stripe"], &["a_class_of_a_later_build"]),
    ];
    for (secret, (tags, classes)) in (10..).zip(cases) {
        let mut entered = plain(VALUE, world.clock.now());
        entered.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        entered.signed_gates = Some(phone.gates(classes));
        let _ = world.seal(&world.a, address(1, secret, 1), &entered);
    }
}

#[test]
fn regate_refuses_a_class_that_can_never_match_and_gates_on_a_released_secret() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let phone = Approver::new(1);
    let regate = |at, envelope: &[u8], classes: &[&str]| {
        let statement = gate_change(at, Some(phone.gates(classes)));
        world.a.vault.regate(&RegateRequest {
            address: at,
            envelope,
            statement: &statement,
            signature: None,
        })
    };
    let at = address(1, 7, 1);
    let open = world.seal_active(&world.a, at, &plain(VALUE, world.clock.now()));
    assert_eq!(
        regate(at, &open.envelope, &["payment"]).unwrap_err(),
        unreachable()
    );
    assert!(regate(at, &open.envelope, &["destroy_data"]).is_ok());

    // A secret whose value may be released to an extension takes no signed gates: the app would
    // ask for the release instead of the gated call.
    let released = address(1, 8, 1);
    let mut entered = plain(VALUE, world.clock.now());
    entered.extension_keys_sha256 = vec!["0".repeat(64)];
    let sealed = world.seal_active(&world.a, released, &entered);
    let refused = regate(released, &sealed.envelope, &["destroy_data"]).unwrap_err();
    assert_eq!(
        refused,
        Refused {
            code: Code::SecretValueInvalid,
            cause: None
        }
    );
    // Only the first regate above left a candidate.
    assert_eq!(world.a.keys.list("dk/").unwrap().len(), 3);
}
