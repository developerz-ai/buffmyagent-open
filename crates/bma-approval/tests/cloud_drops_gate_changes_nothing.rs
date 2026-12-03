//! A cloud config that drops a gate changes nothing on the helper (contracts "Trust roots"; only a
//! person can turn off a human-required gate). An unsigned config may only append (decision 066).

#![cfg(test)]

mod support;

use bma_approval::change::{GateStatus, apply_unsigned};
use bma_approval::gates::GateRule;
use bma_approval::matcher::{Match, SqlMatch};
use bma_approval::sealed::Opened;
use bma_approval::{ConsentFromCloud, Gate, GateSet, Level, Reason, Refusal, Tier};
use bma_types::Code;
use support::{Approver, NOW, call, ledger, pins, post, sql_facts};

fn refused() -> Result<GateSet, Refusal> {
    Err(Refusal::code(Code::HelperGateSignature))
}

/// The built-in set after the person raised `destroy.sql` to `signed` with a quorum of two.
fn current() -> GateSet {
    let mut set = GateSet::builtin();
    let rule = destroy(&mut set);
    rule.level = Level::Signed;
    rule.quorum = 2;
    set
}

fn next(edit: impl FnOnce(&mut GateSet)) -> GateSet {
    let mut set = current();
    set.rev += 1;
    edit(&mut set);
    set
}

fn destroy(set: &mut GateSet) -> &mut GateRule {
    set.rules
        .iter_mut()
        .find(|rule| rule.id == "destroy.sql")
        .unwrap()
}

#[test]
fn a_config_that_drops_narrows_or_lowers_a_rule_is_refused_whole() {
    let current = current();
    let cases = [
        next(|set| set.rules.retain(|rule| rule.id != "destroy.sql")),
        next(|set| {
            destroy(set).matches.sql = Some(SqlMatch {
                classes: Some(vec!["destructive".to_owned()]),
                ..SqlMatch::default()
            });
        }),
        next(|set| destroy(set).level = Level::Consent),
        next(|set| destroy(set).quorum = 1),
        next(|set| destroy(set).tier = Tier::High),
        next(|set| destroy(set).class = "destroy_dat".to_owned()),
        next(|set| set.consent_from_cloud = ConsentFromCloud::Refuse),
        // Appends a rule, and drops one in the same message: refused whole.
        next(|set| {
            set.rules.retain(|rule| rule.id != "destroy.sql");
            set.rules.push(extra());
        }),
    ];
    for (index, incoming) in cases.iter().enumerate() {
        assert_eq!(
            apply_unsigned(&current, incoming),
            refused(),
            "case {index}"
        );
    }
}

#[test]
fn after_a_refused_drop_a_drop_statement_still_needs_a_proof() {
    let current = current();
    let dropped = next(|set| set.rules.clear());
    assert_eq!(apply_unsigned(&current, &dropped), refused());

    let ana = Approver::new(1, "ana");
    let gate = Gate::new(Opened::Ok(pins(&[(&ana, Tier::High)])), Opened::Ok(current));
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("destructive", "DROP");
    let (ledger, _) = ledger("drop-still-gated");
    assert_eq!(
        gate.check(&call(&request, &facts, None), &ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
}

#[test]
fn a_config_that_only_appends_a_rule_is_applied() {
    let current = current();
    let incoming = next(|set| set.rules.push(extra()));
    let applied = apply_unsigned(&current, &incoming).unwrap();
    assert_eq!(applied, incoming);
    assert_eq!(GateStatus::of(&applied).rev, current.rev + 1);
    assert_ne!(GateStatus::of(&applied).sha256, current.sha256());
}

#[test]
fn the_same_set_again_is_a_no_op_and_an_older_rev_is_refused() {
    let current = current();
    assert_eq!(apply_unsigned(&current, &current), Ok(current.clone()));
    let mut stale = current.clone();
    stale.rules.push(extra());
    assert_eq!(apply_unsigned(&current, &stale), refused());
}

fn extra() -> GateRule {
    GateRule {
        id: "person.drop-on-friday".to_owned(),
        class: "destroy_data".to_owned(),
        matches: Match {
            kind: Some(vec!["sql".to_owned()]),
            ..Match::default()
        },
        level: Level::Signed,
        tier: Tier::Low,
        quorum: 1,
    }
}

#[test]
fn an_unsigned_config_cannot_spend_the_rev_counter() {
    let current = current();
    let mut jump = next(|set| set.rules.push(extra()));
    jump.rev = u64::MAX;
    assert_eq!(apply_unsigned(&current, &jump), refused());
    jump.rev = current.rev + 2;
    assert_eq!(apply_unsigned(&current, &jump), refused());
}

#[test]
fn numbers_past_two_to_the_53_and_a_spent_rev_are_refused() {
    let mut spent = current();
    spent.rev = bma_approval::gates::MAX_SAFE_INTEGER;
    assert!(spent.validate().is_err());
    let mut amount = current();
    amount.rules[0].matches.extracted = Some(bma_approval::matcher::ExtractedMatch {
        amount_gte_minor: Some(9_007_199_254_740_993),
        ..Default::default()
    });
    assert!(amount.validate().is_err());
}

#[test]
fn a_rule_changed_only_past_double_precision_is_still_a_change() {
    // Two values JCS would print alike: the structural comparison still sees them differ.
    let mut base = current();
    base.rules[0].matches.extracted = Some(bma_approval::matcher::ExtractedMatch {
        amount_gte_minor: Some(9_007_199_254_740_992),
        ..Default::default()
    });
    let mut changed = base.clone();
    changed.rev += 1;
    changed.rules[0].matches.extracted = Some(bma_approval::matcher::ExtractedMatch {
        amount_gte_minor: Some(9_007_199_254_740_993),
        ..Default::default()
    });
    assert!(!bma_approval::change::keeps_every_rule(&base, &changed));
}
