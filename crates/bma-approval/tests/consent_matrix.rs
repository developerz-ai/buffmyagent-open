//! Every row of `105/05` step 5: when the relayed consent claim is enough, and when only a proof
//! is.

#![cfg(test)]

mod support;

use bma_approval::local::gates_strict;
use bma_approval::sealed::Opened;
use bma_approval::{Consent, Gate, GateSet, Level, Reason, Refusal, Tier, Verdict};
use support::{Approver, NOW, call, ledger, pins, post, request_proof, sql_facts};

const CONFIRMED: Consent = Consent {
    confirmed_by_user: true,
    attended: true,
};

fn gate(set: GateSet) -> Gate {
    let ana = Approver::new(1, "ana");
    Gate::new(Opened::Ok(pins(&[(&ana, Tier::High)])), Opened::Ok(set))
}

fn signed_set() -> GateSet {
    let mut set = GateSet::builtin();
    for rule in &mut set.rules {
        rule.level = Level::Signed;
    }
    set
}

#[test]
fn consent_rows() {
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("destructive", "DROP");
    let (ledger, _) = ledger("consent-matrix");
    let missing = || Err(Refusal::approval(Reason::Missing));
    let consented = || Ok(Verdict::Consented(vec!["destroy.sql".to_owned()]));
    // (set, token kind, consent, expected)
    let rows = [
        (GateSet::builtin(), "client", CONFIRMED, consented()),
        (
            GateSet::builtin(),
            "client",
            Consent {
                attended: false,
                ..CONFIRMED
            },
            missing(),
        ),
        (
            GateSet::builtin(),
            "client",
            Consent {
                confirmed_by_user: false,
                ..CONFIRMED
            },
            missing(),
        ),
        (GateSet::builtin(), "api", CONFIRMED, missing()),
        // An agent token's `confirmed_by_user: true` is never consent.
        (GateSet::builtin(), "agent", CONFIRMED, missing()),
        // `gates strict on`: the relayed claim no longer counts.
        (
            gates_strict(&GateSet::builtin(), true),
            "client",
            CONFIRMED,
            missing(),
        ),
        // A `signed` rule always needs a proof.
        (signed_set(), "client", CONFIRMED, missing()),
    ];
    for (index, (set, token_kind, consent, expected)) in rows.into_iter().enumerate() {
        let mut facts = facts.clone();
        facts.token_kind = Some(token_kind.to_owned());
        let mut context = call(&request, &facts, None);
        context.token_kind = token_kind;
        context.consent = consent;
        assert_eq!(
            gate(set).check(&context, &ledger, NOW),
            expected,
            "row {index}"
        );
    }
}

#[test]
fn a_proof_releases_every_row_that_consent_does_not() {
    let ana = Approver::new(1, "ana");
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("destructive", "DROP");
    let proof = request_proof(
        &request,
        vec![ana.p256(&request.canonical_bytes().unwrap())],
    );
    let (ledger, _) = ledger("consent-proof");
    let mut context = call(&request, &facts, Some(&proof));
    context.consent = CONFIRMED;
    assert_eq!(
        gate(signed_set()).check(&context, &ledger, NOW),
        Ok(Verdict::Approved(vec!["destroy.sql".to_owned()]))
    );
}

#[test]
fn an_ungated_call_goes_at_once_whatever_it_carries() {
    let request = post(b"SELECT 1");
    let facts = sql_facts("read", "SELECT");
    let (ledger, _) = ledger("consent-ungated");
    let context = call(&request, &facts, None);
    assert_eq!(
        gate(signed_set()).check(&context, &ledger, NOW),
        Ok(Verdict::Ungated)
    );
    // Strict mode changes nothing for an ungated call; switching it back restores consent.
    let strict = gates_strict(&GateSet::builtin(), true);
    assert_eq!(strict.rev, 2);
    assert_eq!(
        gates_strict(&strict, false).consent_from_cloud,
        GateSet::builtin().consent_from_cloud
    );
    assert_eq!(
        gate(strict).check(&context, &ledger, NOW),
        Ok(Verdict::Ungated)
    );
}

#[test]
fn with_no_active_approver_a_gated_call_names_no_approver() {
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("unknown", "DROP");
    let (ledger, _) = ledger("consent-no-approver");
    let gate = Gate::new(Opened::Missing, Opened::Missing);
    assert_eq!(
        gate.check(&call(&request, &facts, None), &ledger, NOW),
        Err(Refusal::approval(Reason::NoApprover))
    );
}

#[test]
fn two_token_kinds_that_disagree_never_give_consent() {
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("destructive", "DROP");
    let (ledger, _) = ledger("consent-two-kinds");
    let mut context = call(&request, &facts, None);
    context.token_kind = "client";
    context.consent = CONFIRMED;
    // `sql_facts` says the rules saw an agent token; the call claims a client.
    assert_eq!(
        gate(GateSet::builtin()).check(&context, &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}
