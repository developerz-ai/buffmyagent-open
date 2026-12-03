//! Contracts "Trust roots": a key present only in the cloud is refused.

#![cfg(test)]

mod support;

use bma_approval::ledger::{Consumption, Ledger};
use bma_approval::{Gate, GateSet, Reason, Refusal, Tier, sealed::Opened};
use support::{Approver, NOW, call, ledger, payment_facts, pins, post, request_proof};

#[test]
fn a_proof_by_an_unpinned_key_is_unknown_key_and_consumes_nothing() {
    let pinned = Approver::new(1, "ana");
    let cloud = Approver::new(9, "mallory");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&pinned, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{\"amount\":5000}");
    let message = request.canonical_bytes().unwrap();
    let proof = request_proof(&request, vec![cloud.p256(&message)]);
    let facts = payment_facts();
    let (ledger, _) = ledger("cloud-only");

    let refused = gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW);

    assert_eq!(refused, Err(Refusal::approval(Reason::UnknownKey)));
    assert!(
        !ledger
            .seen(&Consumption::nonce_key(&request.nonce))
            .unwrap()
    );

    // The same proof signed by the pinned key goes, which proves the refusal was the key.
    let proof = request_proof(&request, vec![pinned.p256(&message)]);
    assert!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW)
            .is_ok()
    );
}

#[test]
fn a_key_the_cloud_names_under_a_pinned_users_name_is_still_unknown() {
    let pinned = Approver::new(1, "ana");
    let cloud = Approver::new(9, "ana");
    let gate = Gate::new(
        Opened::Ok(pins(&[(&pinned, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![cloud.p256(&request.canonical_bytes().unwrap())],
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("cloud-only-same-user");
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::UnknownKey))
    );
}
