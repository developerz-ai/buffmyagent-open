//! What a sealed gate class asks a proof for on the sidecar (plan 104 slice 25, step 15):
//! [`gate_set`], the rule set [`crate::gate`] feeds the helper's matcher.
//!
//! One rule, the same for every class this build knows (`payment`, `production_deploy`,
//! `destroy_data`): with a signed class sealed, every call through the secret that is not
//! provably a read needs a proof.
//!
//! | What runs | A read when |
//! |---|---|
//! | An `http` call | The method is `GET`, `HEAD` or `OPTIONS` and no header is one of [`METHOD_OVERRIDE_HEADERS`], which many servers read as the method |
//! | A `sql` call | The executor classed the statement `read`, by the rules of a write connection (`bma-exec`, `sql/facts.rs`) |
//! | An `mcp_http` message | Never: this build does not read the message, so `initialize` and `tools/list` need a proof too |
//! | An `s3_presign` link | It allows a `GET` or `HEAD` of the object: an upload is a write, one with `overwrite` a delete |
//!
//! Which of these runs is the request's `connection.kind`, the app's text. It picks the
//! executor's path and nothing in the rules: no rule names a kind, a tag, an environment or a
//! path, so no field the app writes takes a call out of the set (review round 3, B1: under
//! `destroy_data` the rules used to name kinds, and an MCP secret relabelled `http` sent a
//! `tools/call` that deletes with no proof). A sealed class this build does not know gates
//! every call, reads too ([`UNKNOWN_CLASS`]).

use bma_approval::matcher::{HttpMatch, Match};
use bma_approval::{ConsentFromCloud, GateRule, GateSet, Level, Tier};
use bma_vault::managed::SignedGates;

/// The rule that stands in for a sealed class no built-in rule has: every call needs a proof.
pub const UNKNOWN_CLASS: &str = "sealed.unknown-class";
/// The request headers servers take the method from instead of the request line. The gate is
/// handed header names in lower case with `_` read as `-` ([`crate::gate::facts_of`]).
pub const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// The id of the rule that asks a proof for every call of a secret sealed with `class` that is
/// not a read.
#[must_use]
pub fn not_read_rule(class: &str) -> String {
    format!("sealed.{class}.not-read")
}

/// The id of the rule that asks a proof for a call of a secret sealed with `class` that carries
/// one of [`METHOD_OVERRIDE_HEADERS`], whatever its method.
#[must_use]
pub fn override_rule(class: &str) -> String {
    format!("sealed.{class}.method-override")
}

/// The rules a sealed set enforces, relayed consent refused: two per known class, named after
/// it, and [`UNKNOWN_CLASS`] for any other. The table is in the module comment.
///
/// This is wider than the helper's reading of the same classes (`docs/trust.md`, "Gates"): the
/// helper is told about the connection, the sidecar is not, and a class that silently never
/// matched would be a gate that is not there. A class keeps the tier of its built-in rules.
#[must_use]
pub fn gate_set(sealed: &SignedGates) -> GateSet {
    let builtin = GateSet::builtin();
    let tier_of = |class: &str| {
        let of_class = builtin.rules.iter().filter(|rule| rule.class == class);
        of_class.map(|rule| rule.tier).max()
    };
    let rule = |id: String, class: &str, matches: Match, level: Level, tier: Tier| GateRule {
        id,
        class: class.to_owned(),
        matches,
        level,
        tier,
        quorum: 1,
    };
    let mut rules = Vec::new();
    let mut unknown = false;
    for class in sealed.classes() {
        let Some(tier) = tier_of(class) else {
            unknown = true;
            continue;
        };
        let not_read = Match {
            effect: Some(vec!["write".to_owned(), "delete".to_owned()]),
            ..Match::default()
        };
        let overridden = Match {
            http: Some(HttpMatch {
                header_name_any: Some(METHOD_OVERRIDE_HEADERS.map(str::to_owned).to_vec()),
                ..HttpMatch::default()
            }),
            ..Match::default()
        };
        rules.push(rule(
            not_read_rule(class),
            class,
            not_read,
            Level::Consent,
            tier,
        ));
        rules.push(rule(
            override_rule(class),
            class,
            overridden,
            Level::Consent,
            tier,
        ));
    }
    if unknown {
        rules.push(rule(
            UNKNOWN_CLASS.to_owned(),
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
