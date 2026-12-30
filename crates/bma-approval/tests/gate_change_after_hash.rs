//! A signed `bma.gate-change.v1` applies only the set whose JCS hashes to the signed
//! `after_sha256`. A validly signed statement delivered with another set changes nothing.

#![cfg(test)]

mod support;

use bma_approval::change::{Enrolment, SignedGateChange, apply_signed};
use bma_approval::gates::{GateSet, MAX_SAFE_INTEGER};
use bma_approval::local::gates_strict;
use bma_approval::sealed::{MacKey, Opened, WriteError};
use bma_approval::store::TrustDir;
use bma_approval::{ConsentFromCloud, Refusal, Tier};
use bma_types::Code;
use serde_json::json;
use support::{Approver, HELPER, NOW, ORG, ledger, pins, scratch, statement};

const ENROLMENT: Enrolment<'static> = Enrolment {
    helper: HELPER,
    org: ORG,
};

fn signed(
    by: &Approver,
    current: &GateSet,
    replacement: GateSet,
    edit: impl FnOnce(&mut serde_json::Value),
) -> SignedGateChange {
    let mut value = json!({
        "t": "bma.gate-change.v1", "org": ORG, "iat": NOW - 10, "exp": NOW + 300,
        "nonce": "AAECAwQFBgcICQoLDA0ODw", "helpers": [HELPER], "rev": replacement.rev,
        "before_sha256": current.sha256(), "after_sha256": replacement.sha256(),
        "change_sha256": "0".repeat(64), "summary": "Turn on strict consent",
    });
    edit(&mut value);
    let text = statement(&value);
    SignedGateChange {
        signatures: vec![by.p256(text.as_bytes())],
        statement: text,
        replacement,
    }
}

fn stricter(current: &GateSet) -> GateSet {
    let mut set = current.clone();
    set.rev += 1;
    set.consent_from_cloud = ConsentFromCloud::Refuse;
    set
}

/// Past 2^53 - 1 the server reads another `rev` than the helper wrote, so no change is written
/// there, `gates strict` included, which checks nothing else about its set.
#[test]
fn a_change_never_takes_rev_past_what_json_holds_exactly() {
    let dir = TrustDir::new(scratch("gate-change-rev-end"));
    std::fs::create_dir_all(dir.path()).unwrap();
    let _ = std::fs::remove_file(dir.consumed_path());
    let (key, anchors) = (MacKey::new([3; 32]), dir.consumed().unwrap());
    let mut current = GateSet::builtin();
    current.rev = MAX_SAFE_INTEGER - 2;
    dir.save_gates(&key, &anchors, &current).unwrap();
    let last = gates_strict(&current, true);
    dir.replace_gates(&key, &anchors, &current, &last).unwrap();
    assert_eq!(last.rev, MAX_SAFE_INTEGER - 1);
    assert!(matches!(
        dir.replace_gates(&key, &anchors, &last, &gates_strict(&last, false)),
        Err(WriteError::Spent)
    ));
    let held = dir.load_gates(&key, &anchors).unwrap();
    assert_eq!(held, Opened::Ok(last), "the set on disk is unchanged");
}

#[test]
fn a_signed_statement_with_another_set_is_refused_and_the_file_is_unchanged() {
    let dir = TrustDir::new(scratch("gate-change-dir"));
    std::fs::create_dir_all(dir.path()).unwrap();
    let key = MacKey::new([3; 32]);
    let current = GateSet::builtin();
    let _ = std::fs::remove_file(dir.consumed_path());
    let anchors = dir.consumed().unwrap();
    dir.save_gates(&key, &anchors, &current).unwrap();

    let ana = Approver::new(1, "ana");
    let store = pins(&[(&ana, Tier::High)]);
    let mut change = signed(&ana, &current, stricter(&current), |_| {});
    let mut swapped = stricter(&current);
    swapped.rules.clear();
    change.replacement = swapped;
    let (ledger, _) = ledger("gate-change-swap");

    let result = apply_signed(&current, &change, &store, ENROLMENT, &ledger, NOW);
    assert_eq!(result, Err(Refusal::code(Code::HelperGateSignature)));
    assert_eq!(dir.load_gates(&key, &anchors).unwrap(), Opened::Ok(current));
}

#[test]
fn the_signed_set_applies_once() {
    let current = GateSet::builtin();
    let ana = Approver::new(1, "ana");
    let store = pins(&[(&ana, Tier::High)]);
    let change = signed(&ana, &current, stricter(&current), |_| {});
    let (ledger, _) = ledger("gate-change-once");
    let applied = apply_signed(&current, &change, &store, ENROLMENT, &ledger, NOW).unwrap();
    assert_eq!(applied, stricter(&current));
    // The same statement again, even against the old set, is spent.
    assert_eq!(
        apply_signed(&current, &change, &store, ENROLMENT, &ledger, NOW),
        Err(Refusal::code(Code::HelperGateSignature))
    );
}

#[test]
fn every_other_broken_rule_is_refused() {
    let current = GateSet::builtin();
    let ana = Approver::new(1, "ana");
    let low = Approver::new(2, "ben");
    let stranger = Approver::new(9, "mallory");
    let store = pins(&[(&ana, Tier::High), (&low, Tier::Low)]);
    let replacement = stricter(&current);
    let mut same_rev = replacement.clone();
    same_rev.rev = current.rev;
    let cases = [
        signed(&low, &current, replacement.clone(), |_| {}),
        signed(&stranger, &current, replacement.clone(), |_| {}),
        signed(&ana, &current, same_rev, |_| {}),
        signed(&ana, &current, replacement.clone(), |v| {
            v["before_sha256"] = json!("0".repeat(64))
        }),
        signed(&ana, &current, replacement.clone(), |v| {
            v["helpers"] = json!(["hlp_other"])
        }),
        signed(&ana, &current, replacement.clone(), |v| {
            v["org"] = json!("another-org")
        }),
        signed(&ana, &current, replacement.clone(), |v| {
            v["exp"] = json!(NOW - 200)
        }),
        signed(&ana, &current, replacement.clone(), |v| {
            v["exp"] = json!(NOW + 900)
        }),
        // Issued in the future: it would outlive its 10 minutes.
        signed(&ana, &current, replacement.clone(), |v| {
            v["iat"] = json!(NOW + 121);
            v["exp"] = json!(NOW + 300)
        }),
        signed(&ana, &current, replacement.clone(), |v| {
            v["extra"] = json!(1)
        }),
        signed(&ana, &current, replacement, |v| {
            v["t"] = json!("bma.task-scope.v1")
        }),
    ];
    for (index, change) in cases.iter().enumerate() {
        let (ledger, _) = ledger(&format!("gate-change-broken-{index}"));
        assert_eq!(
            apply_signed(&current, change, &store, ENROLMENT, &ledger, NOW),
            Err(Refusal::code(Code::HelperGateSignature)),
            "case {index}"
        );
    }
}

#[test]
fn two_changes_computed_from_one_set_cannot_both_land() {
    let dir = TrustDir::new(scratch("gate-change-race"));
    let _ = std::fs::remove_dir_all(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    let key = MacKey::new([3; 32]);
    let anchors = dir.consumed().unwrap();
    let current = GateSet::builtin();
    dir.save_gates(&key, &anchors, &current).unwrap();
    let signed_next = stricter(&current);
    dir.replace_gates(&key, &anchors, &current, &signed_next)
        .unwrap();
    // An unsigned addition computed from the old set arrives late: refused, the signed set stays.
    let mut late = current.clone();
    late.rev += 1;
    assert!(matches!(
        dir.replace_gates(&key, &anchors, &current, &late),
        Err(WriteError::Stale)
    ));
    assert!(matches!(
        dir.replace_gates(&key, &anchors, &signed_next, &current),
        Err(WriteError::Stale)
    ));
    assert_eq!(
        dir.load_gates(&key, &anchors).unwrap(),
        Opened::Ok(signed_next)
    );
}
