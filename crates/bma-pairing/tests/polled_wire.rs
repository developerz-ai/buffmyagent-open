//! `enrol-poll`'s answer as the server writes it, read from JSON.

#![cfg(test)]

mod support;

use bma_approval::GateSet;
use bma_pairing::Polled;
use serde_json::{Value, json};
use support::{Browser, Helper, ORIGIN, Passkey};

fn read(value: &Value) -> Result<Polled, serde_json::Error> {
    serde_json::from_str(&value.to_string())
}

#[test]
fn an_approved_answer_reads_from_json_and_passes_the_check() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let relayed = person.relayed();
    let answer = json!({
        "state": "approved",
        "helper_id": "hlp_01jabcdefghjkmnpqrstvwxyz0",
        "org": support::ORG,
        "org_slug": "acme",
        "approvers": [{
            "device": relayed.device, "user": relayed.user, "name": relayed.name,
            "spki": relayed.spki,
        }],
        "assertion": person.assert(&browser.digest_hex(), ORIGIN),
        "gates": GateSet::builtin(),
        "origins": [ORIGIN],
        "rp_id": support::RP_ID,
    });
    let Polled::Approved(approved) = read(&answer).unwrap() else {
        panic!("not approved");
    };
    let checked = helper.enrolment().check(&approved).unwrap();
    assert_eq!(checked.phrase.join(" "), browser.words());

    // A `--code-file` answer has no assertion.
    let mut preapproved = answer.clone();
    preapproved.as_object_mut().unwrap().remove("assertion");
    let Polled::Approved(approved) = read(&preapproved).unwrap() else {
        panic!("not approved");
    };
    assert_eq!(approved.assertion, None);

    // A member the helper does not know, or a missing one, is not skipped over.
    let mut unknown = answer.clone();
    unknown["approvers"][0]["tier"] = json!("high");
    assert!(read(&unknown).is_err());
    let mut missing = answer;
    missing.as_object_mut().unwrap().remove("gates");
    assert!(read(&missing).is_err());
}

#[test]
fn a_pending_answer_reads_and_another_state_does_not() {
    assert_eq!(
        read(&json!({ "state": "pending" })).unwrap(),
        Polled::Pending
    );
    for other in [json!({ "state": "denied" }), json!({}), json!("pending")] {
        assert!(read(&other).is_err(), "{other}");
    }
}
