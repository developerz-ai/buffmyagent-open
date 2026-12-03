//! The risky part of pairing: a control plane that inserts its own approver key or swaps the
//! helper's vault key between the browser's approval (step 5) and the helper's poll (step 8).

#![cfg(test)]

mod support;

use bma_approval::{GateSet, Refusal};
use bma_pairing::{Answer, accept};
use bma_types::Code;
use support::{Browser, Helper, ORIGIN, Passkey, approved};

#[test]
fn an_honest_pairing_shows_the_same_words_on_both_sides() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    let checked = helper.enrolment().check(&answer).unwrap();
    assert_eq!(checked.phrase.join(" "), browser.words());
    let kept = accept(
        checked,
        Answer::AssumePhrase(&browser.words().to_uppercase()),
    )
    .unwrap();
    assert_eq!(kept.pins.pins.len(), 1);
    assert!(kept.phrase_confirmed);
    assert_eq!(kept.pins.pins[0].added_by, "pair");
}

#[test]
fn a_swapped_vault_key_is_refused_before_any_words_are_shown() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    // The cloud showed the browser its own vault key, so the person approved that digest.
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: vec![9; 65],
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    assert_eq!(
        helper.enrolment().check(&answer),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
}

#[test]
fn an_added_approver_key_changes_the_words_and_the_assumed_phrase_refuses() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let cloud = Passkey::new(9, support::USER);
    // The browser pins only the person's passkey and computes its words from that.
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    // The cloud relays both keys to the helper and approves with its own key over the helper's
    // true digest, which therefore covers both keys.
    let seen_by_helper = Browser {
        approvers: vec![&person, &cloud],
        ..browser_clone(&browser)
    };
    let answer = approved(
        &[&person, &cloud],
        cloud.assert(&seen_by_helper.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    let checked = helper.enrolment().check(&answer).unwrap();
    assert_ne!(checked.phrase.join(" "), browser.words());
    assert_eq!(
        accept(checked.clone(), Answer::AssumePhrase(&browser.words())),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
    assert_eq!(
        accept(checked, Answer::No),
        Err(Refusal::code(Code::HelperEnrolmentInvalid))
    );
}

fn browser_clone<'a>(browser: &Browser<'a>) -> Browser<'a> {
    Browser {
        identity_spki: browser.identity_spki.clone(),
        vault_public: browser.vault_public.clone(),
        approvers: browser.approvers.clone(),
        gates: browser.gates.clone(),
    }
}
