//! Adding or replacing an approver key needs a pinned signature or local access. Until `108/08`
//! lands the statement parser, any tunnel message that would add a pin is refused.

#![cfg(test)]

mod support;

use bma_approval::change::{CloudApproverChange, apply_cloud_approver};
use bma_approval::local::{approvers_list, approvers_restore};
use bma_approval::sealed::Opened;
use bma_approval::{Gate, GateSet, Reason, Refusal, Tier};
use bma_types::Code;
use serde_json::json;
use support::{Approver, NOW, call, ledger, payment_facts, pins, post, request_proof};

#[test]
fn a_cloud_add_or_resume_is_refused_and_changes_nothing() {
    let ana = Approver::new(1, "ana");
    let mut store = pins(&[(&ana, Tier::High)]);
    let before = store.clone();
    let mallory = Approver::new(9, "mallory");
    let statement = json!({ "device": mallory.device, "keys": [{ "tier": "high" }] });
    for change in [
        CloudApproverChange::Add {
            statement: statement.clone(),
        },
        CloudApproverChange::Resume { statement },
    ] {
        assert_eq!(
            apply_cloud_approver(&mut store, &change),
            Err(Refusal::code(Code::HelperKeyNotPinned))
        );
    }
    assert_eq!(store, before);
}

#[test]
fn an_add_arrives_as_a_tagged_message_and_unknown_ops_do_not_parse() {
    let add: CloudApproverChange =
        serde_json::from_value(json!({ "op": "add", "statement": {} })).unwrap();
    assert!(matches!(add, CloudApproverChange::Add { .. }));
    assert!(serde_json::from_value::<CloudApproverChange>(json!({ "op": "replace" })).is_err());
}

#[test]
fn an_unsigned_cloud_revoke_suspends_and_only_local_access_restores() {
    let ana = Approver::new(1, "ana");
    let mut store = pins(&[(&ana, Tier::High)]);
    let revoke = CloudApproverChange::Revoke {
        device: ana.device.clone(),
    };
    assert_eq!(apply_cloud_approver(&mut store, &revoke), Ok(true));
    assert_eq!(approvers_list(&store)[0].state, "suspended");

    // A suspended pin approves nothing: the last active pin is gone, so nobody can approve.
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("suspended");
    let gate = Gate::new(Opened::Ok(store.clone()), Opened::Ok(GateSet::builtin()));
    assert_eq!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW),
        Err(Refusal::approval(Reason::NoApprover))
    );

    // The cloud cannot lift it; the person at the machine can.
    assert!(approvers_restore(&mut store, &ana.device));
    let gate = Gate::new(Opened::Ok(store), Opened::Ok(GateSet::builtin()));
    assert!(
        gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW)
            .is_ok()
    );
}

#[test]
fn a_revoked_pin_cannot_be_added_again_under_its_device_or_key() {
    let ana = Approver::new(1, "ana");
    let mut store = pins(&[(&ana, Tier::High)]);
    assert!(store.revoke(&ana.device, NOW));
    assert_eq!(
        store.add(ana.pin(Tier::High)),
        Err(Refusal::code(Code::HelperKeyNotPinned))
    );
    let mut renamed = ana.pin(Tier::High);
    renamed.device = "another-device".to_owned();
    assert_eq!(
        store.add(renamed),
        Err(Refusal::code(Code::HelperKeyNotPinned))
    );
}
