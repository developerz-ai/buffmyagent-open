//! What a sealed gate class asks a proof for on the sidecar (plan 104 slice 25, step 15):
//! [`gate_set`], the rule set [`crate::gate`] feeds the helper's matcher.

use bma_approval::matcher::Match;
use bma_approval::{ConsentFromCloud, GateRule, GateSet, Level, Tier};
use bma_vault::managed::SignedGates;

/// The rule that stands in for a sealed class no built-in rule has: every call needs a proof.
pub const UNKNOWN_CLASS: &str = "sealed.unknown-class";
/// The rule that gates an HTTP `DELETE` for a secret sealed with [`DESTROY_CLASS`]: the built-in
/// set only knows destructive SQL.
pub const HTTP_DELETE: &str = "sealed.destroy-http-delete";
/// The class of destroying data.
pub const DESTROY_CLASS: &str = "destroy_data";

/// The rules a sealed set enforces: the built-in ones of its classes, read for a secret instead
/// of a connection, relayed consent refused.
///
/// The built-in rules ask about the connection (its tags, its environment). Here the person
/// sealed the class into this one secret, so that precondition is dropped: `payment` gates
/// every call that is not a read, `production_deploy` every such call to a deploy path,
/// `destroy_data` destructive SQL and an HTTP `DELETE` ([`HTTP_DELETE`]), and a class no built-in
/// rule has gates every call ([`UNKNOWN_CLASS`]). This is wider than the helper's reading of the
/// same classes (`docs/trust.md`, "Gates"): the helper is told about the connection, the sidecar
/// is not, and a class that silently never matched would be a gate that is not there.
#[must_use]
pub fn gate_set(sealed: &SignedGates) -> GateSet {
    let builtin = GateSet::builtin();
    let listed = |class: &str| sealed.classes().iter().any(|listed| listed == class);
    let mut rules: Vec<GateRule> = builtin
        .rules
        .iter()
        .filter(|rule| listed(&rule.class))
        .cloned()
        .map(|mut rule| {
            rule.matches.connection = None;
            rule
        })
        .collect();
    let rule = |id: &str, class: &str, matches: Match, level: Level, tier: Tier| GateRule {
        id: id.to_owned(),
        class: class.to_owned(),
        matches,
        level,
        tier,
        quorum: 1,
    };
    if listed(DESTROY_CLASS) {
        let delete = Match {
            kind: Some(vec!["http".to_owned()]),
            effect: Some(vec!["delete".to_owned()]),
            ..Match::default()
        };
        rules.push(rule(
            HTTP_DELETE,
            DESTROY_CLASS,
            delete,
            Level::Consent,
            Tier::Low,
        ));
    }
    let known = |class: &String| builtin.rules.iter().any(|rule| rule.class == *class);
    if !sealed.classes().iter().all(known) {
        rules.push(rule(
            UNKNOWN_CLASS,
            "sealed",
            Match::default(),
            Level::Signed,
            Tier::High,
        ));
    }
    GateSet {
        rev: builtin.rev,
        rules,
        consent_from_cloud: ConsentFromCloud::Refuse,
    }
}
