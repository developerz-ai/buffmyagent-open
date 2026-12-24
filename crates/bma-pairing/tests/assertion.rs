//! The approval assertion of step 5, checked as `105/05` step 8 checks passkey evidence.

#![cfg(test)]

mod support;

use bma_approval::Refusal;
use bma_approval::gates::{GateSet, MAX_SAFE_INTEGER};
use bma_approval::local::gates_strict;
use bma_pairing::enrol::MAX_ENROLMENT_REV;
use bma_types::Code;
use support::{Browser, Helper, ORIGIN, Passkey, approved};

fn honest<'a>(helper: &Helper, person: &'a Passkey) -> Browser<'a> {
    Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![person],
        gates: GateSet::builtin(),
    }
}

#[test]
fn an_assertion_over_another_digest_from_another_origin_or_by_an_unrelayed_key_is_refused() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let stranger = Passkey::new(8, support::USER);
    let digest = honest(&helper, &person).digest_hex();
    let cases = [
        person.assert(&"0".repeat(64), ORIGIN),
        person.assert(&digest, "https://evil.example.com"),
        stranger.assert(&digest, ORIGIN),
    ];
    for (index, assertion) in cases.into_iter().enumerate() {
        let answer = approved(&[&person], assertion, GateSet::builtin());
        assert_eq!(
            helper.enrolment().check(&answer),
            Err(Refusal::code(Code::HelperEnrolmentInvalid)),
            "case {index}"
        );
    }
}

#[test]
fn a_weaker_gate_set_or_another_origin_is_refused() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let mut dropped = GateSet::builtin();
    dropped.rules.pop();
    let at_rev = |rev| GateSet {
        rev,
        ..GateSet::builtin()
    };
    // Dropping a rule is refused; a strict default only tightens and is accepted. A `rev` with
    // little room left above it would refuse every later change, signed ones too.
    for (gates, accepted) in [
        (dropped, false),
        (at_rev(MAX_ENROLMENT_REV), true),
        (at_rev(MAX_ENROLMENT_REV + 1), false),
        (at_rev(MAX_SAFE_INTEGER - 1), false),
        (gates_strict(&GateSet::builtin(), true), true),
    ] {
        let browser = Browser {
            gates: gates.clone(),
            ..honest(&helper, &person)
        };
        let answer = approved(
            &[&person],
            person.assert(&browser.digest_hex(), ORIGIN),
            gates,
        );
        assert_eq!(helper.enrolment().check(&answer).is_ok(), accepted);
    }
    let mut unsigned = approved(
        &[&person],
        person.assert(&"0".repeat(64), ORIGIN),
        GateSet::builtin(),
    );
    unsigned.assertion = None;
    assert_eq!(
        helper.enrolment().check(&unsigned),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
    let browser = honest(&helper, &person);
    let mut answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    answer.origins = vec!["https://other.example.com".to_owned()];
    assert_eq!(
        helper.enrolment().check(&answer),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
}

#[test]
fn a_phone_signature_or_a_key_that_is_not_es256_is_refused() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let digest = honest(&helper, &person).digest_hex();
    let mut answer = approved(
        &[&person],
        person.assert(&digest, ORIGIN),
        GateSet::builtin(),
    );
    answer.assertion.as_mut().unwrap().fmt = bma_approval::approvers::Format::P256;
    assert_eq!(
        helper.enrolment().check(&answer),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
    let mut answer = approved(
        &[&person],
        person.assert(&digest, ORIGIN),
        GateSet::builtin(),
    );
    answer.approvers[0].spki = "AAAA".to_owned();
    assert_eq!(
        helper.enrolment().check(&answer),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
}

#[test]
fn only_the_origin_the_helper_was_pointed_at_is_pinned() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = honest(&helper, &person);
    let mut answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    answer.origins.push("https://other.example.com".to_owned());
    let checked = helper.enrolment().check(&answer).unwrap();
    assert_eq!(checked.pins.origins, [ORIGIN.to_owned()]);
}

#[test]
fn an_approver_key_labelled_as_another_person_or_a_bad_org_slug_is_refused() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let other = Passkey::new(2, "0192f0c0-4444-7000-8000-000000000009");
    let browser = Browser {
        approvers: vec![&person, &other],
        ..honest(&helper, &person)
    };
    let answer = approved(
        &[&person, &other],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    assert_eq!(
        helper.enrolment().check(&answer),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );

    let browser = honest(&helper, &person);
    for slug in ["../x", "", "-acme", "Acme", &"a".repeat(65)] {
        let mut answer = approved(
            &[&person],
            person.assert(&browser.digest_hex(), ORIGIN),
            GateSet::builtin(),
        );
        answer.org_slug = slug.to_owned();
        assert_eq!(
            helper.enrolment().check(&answer),
            Err(Refusal::code(Code::HelperEnrolmentInvalid)),
            "{slug}"
        );
    }
}
