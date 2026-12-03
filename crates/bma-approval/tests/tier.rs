//! Tiers and quorum: a `low` key never releases a `high` rule, and two devices of one person are
//! one approver.

#![cfg(test)]

mod support;

use bma_approval::gates::GateSet;
use bma_approval::sealed::Opened;
use bma_approval::{Gate, Reason, Refusal, Tier};
use support::{Approver, NOW, call, ledger, payment_facts, pins, post, request_proof, sql_facts};

#[test]
fn a_low_key_on_a_high_rule_is_low_tier() {
    let ana = Approver::new(1, "ana");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&ana, Tier::Low)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let (ledger, _) = ledger("tier-low");
    let facts = payment_facts();
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::LowTier))
    );
    // The same key releases a `low` rule.
    let drop = sql_facts("destructive", "DROP");
    assert!(
        gate.check(&call(&request, &drop, Some(&proof)), &ledger, NOW)
            .is_ok()
    );
}

fn quorum_two() -> GateSet {
    let mut set = GateSet::builtin();
    for rule in &mut set.rules {
        rule.quorum = 2;
    }
    set
}

#[test]
fn two_devices_of_one_person_are_one_approver() {
    let phone = Approver::new(1, "ana");
    let laptop = Approver::new(2, "ana");
    let store = pins(&[(&phone, Tier::High), (&laptop, Tier::High)]);
    let gate = Gate::new(Opened::Ok(store), Opened::Ok(quorum_two()));
    let request = post(b"{}");
    let bytes = request.canonical_bytes().unwrap();
    let proof = request_proof(&request, vec![phone.p256(&bytes), laptop.p256(&bytes)]);
    let (ledger, _) = ledger("tier-one-person");
    let facts = payment_facts();
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::TooFew))
    );
}

#[test]
fn two_people_meet_a_quorum_of_two() {
    let ana = Approver::new(1, "ana");
    let ben = Approver::new(2, "ben");
    let store = pins(&[(&ana, Tier::High), (&ben, Tier::High)]);
    let gate = Gate::new(Opened::Ok(store), Opened::Ok(quorum_two()));
    let request = post(b"{}");
    let bytes = request.canonical_bytes().unwrap();
    let (ledger, _) = ledger("tier-two-people");
    let facts = payment_facts();
    let proof = request_proof(&request, vec![ana.p256(&bytes), ben.p256(&bytes)]);
    assert!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW)
            .is_ok()
    );
}

#[test]
fn a_signature_naming_another_person_than_its_pin_is_bad() {
    let ana = Approver::new(1, "ana");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{}");
    let mut signature = ana.p256(&request.canonical_bytes().unwrap());
    signature.user = "ben".to_owned();
    let proof = request_proof(&request, vec![signature]);
    let (ledger, _) = ledger("tier-user");
    let facts = payment_facts();
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::BadSignature))
    );
}

#[test]
fn more_signatures_than_any_quorum_needs_are_refused_unread() {
    let ana = Approver::new(1, "ana");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{}");
    let one = ana.p256(&request.canonical_bytes().unwrap());
    let flood = vec![one; bma_approval::approvers::MAX_SIGNATURES + 1];
    let proof = request_proof(&request, flood);
    let (ledger, _) = ledger("tier-flood");
    assert_eq!(
        gate.check(
            &call(&request, &payment_facts(), Some(&proof)),
            &ledger,
            NOW
        ),
        Err(Refusal::approval(Reason::BadSignature))
    );
}
