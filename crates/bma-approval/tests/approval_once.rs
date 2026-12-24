//! An approval releases one request, matching its hash, once, before expiry (`03-data-model.md`
//! invariant, helper part).

#![cfg(test)]

mod support;

use std::collections::BTreeMap;

use bma_approval::consumed::Consumed;
use bma_approval::sealed::Opened;
use bma_approval::{Gate, GateSet, Reason, Refusal, Tier, Verdict};
use bma_canon::{CanonicalRequest, SecretRole, SecretUse};
use support::{
    Approver, EXP, NOW, call, ledger, payment_facts, pins, post, post_with, request_proof,
};

fn gate(ana: &Approver) -> Gate {
    Gate::new(
        Opened::Ok(pins(&[(ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    )
}

#[test]
fn a_proof_releases_its_request_once() {
    let ana = Approver::new(1, "ana");
    let request = post(b"{\"amount\":5000}");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("once");
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Ok(Verdict::Approved(vec!["payment.tagged".to_owned()]))
    );
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::Replayed))
    );
}

#[test]
fn a_second_request_with_the_same_exec_id_is_replayed() {
    let ana = Approver::new(1, "ana");
    let facts = payment_facts();
    let (ledger, _) = ledger("once-id");
    let first = post_with(b"{}", "AAAAAAAAAAAAAAAAAAAAAA");
    let second = post_with(b"{}", "AQAAAAAAAAAAAAAAAAAAAA");
    for (request, expected) in [(&first, true), (&second, false)] {
        let proof = request_proof(request, vec![ana.p256(&request.canonical_bytes().unwrap())]);
        let verdict = gate(&ana).check(&call(request, &facts, Some(&proof)), &ledger, NOW);
        assert_eq!(verdict.is_ok(), expected);
    }
}

#[test]
fn a_proof_past_exp_and_the_tolerance_is_expired() {
    let ana = Approver::new(1, "ana");
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("once-expired");
    let check = |now| gate(&ana).check(&call(&request, &facts, Some(&proof)), &ledger, now);
    assert_eq!(check(EXP + 121), Err(Refusal::approval(Reason::Expired)));
    // Inside the 120 s tolerance it still goes.
    assert!(check(EXP + 120).is_ok());
}

#[test]
fn one_body_byte_changed_is_a_hash_mismatch() {
    let ana = Approver::new(1, "ana");
    let approved = post(b"{\"amount\":5000}");
    let proof = request_proof(
        &approved,
        vec![ana.p256(&approved.canonical_bytes().unwrap())],
    );
    let sent = post(b"{\"amount\":9000}");
    let facts = payment_facts();
    let (ledger, _) = ledger("once-body");
    assert_eq!(
        gate(&ana).check(&call(&sent, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::HashMismatch))
    );
    // A proof whose text was edited to match, with the old signature, fails on the signature.
    let mut forged = proof.clone();
    forged.canonical = sent.canonical_text().unwrap();
    assert_eq!(
        gate(&ana).check(&call(&sent, &facts, Some(&forged)), &ledger, NOW),
        Err(Refusal::approval(Reason::BadSignature))
    );
}

#[test]
fn another_plain_value_or_item_version_is_a_hash_mismatch() {
    // What a sealed form's rules write, and the version they are read from: the request itself
    // (URL, headers, body) is the same.
    let ana = Approver::new(1, "ana");
    let request = |version: u64, tenant: &str| {
        let mut request = post(b"{\"amount\":5000}");
        let item = "0192f0c0-5555-7000-8000-000000000005".to_owned();
        request.secrets = vec![SecretUse {
            fields: Some(BTreeMap::from([("tenant".to_owned(), tenant.to_owned())])),
            ..SecretUse::new(SecretRole::Connection, item, version)
        }];
        request
    };
    let approved = request(1, "tenant-a");
    let proof = request_proof(
        &approved,
        vec![ana.p256(&approved.canonical_bytes().unwrap())],
    );
    assert!(
        proof
            .canonical
            .contains(r#""fields":{"tenant":"tenant-a"}"#)
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("once-field");
    let check =
        |sent: &CanonicalRequest| gate(&ana).check(&call(sent, &facts, Some(&proof)), &ledger, NOW);
    for sent in [
        request(1, "tenant-b"),
        request(2, "tenant-a"),
        post(b"{\"amount\":5000}"),
    ] {
        assert_eq!(check(&sent), Err(Refusal::approval(Reason::HashMismatch)));
    }
    assert!(check(&approved).is_ok());
}

#[test]
fn a_replay_after_a_process_restart_is_still_refused() {
    let ana = Approver::new(1, "ana");
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let facts = payment_facts();
    let (first, path) = ledger("once-restart");
    assert!(
        gate(&ana)
            .check(&call(&request, &facts, Some(&proof)), &first, NOW)
            .is_ok()
    );
    drop(first);

    let reopened = Consumed::open(&path).unwrap();
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &reopened, NOW),
        Err(Refusal::approval(Reason::Replayed))
    );
    // Purging after the record's life drops it; before, it stays.
    reopened.purge(EXP).unwrap();
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, Some(&proof)), &reopened, NOW),
        Err(Refusal::approval(Reason::Replayed))
    );
}

#[test]
fn a_gated_call_without_a_proof_is_refused_at_once() {
    let ana = Approver::new(1, "ana");
    let request = post(b"{}");
    let facts = payment_facts();
    let (ledger, _) = ledger("once-missing");
    assert_eq!(
        gate(&ana).check(&call(&request, &facts, None), &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}
