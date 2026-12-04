//! What a sealed gate class asks a proof for on the sidecar (plan 104 slice 25, step 15):
//! [`gate_set`], the rule set [`crate::gate`] feeds the helper's matcher.
//!
//! | Sealed class | A proof is needed for |
//! |---|---|
//! | `payment` | Every call that is not a read: HTTP other than `GET`, `HEAD`, `OPTIONS`; SQL other than class `read`; every MCP message |
//! | `production_deploy` | The same: every call that is not a read. Not only a deploy path: a path is the caller's text, and `/v1/deploys.json` or an escaped spelling routes to the same handler |
//! | `destroy_data` | SQL of class `destructive` or `unknown`; an HTTP `DELETE`; an HTTP call that carries a method-override header ([`METHOD_OVERRIDE_HEADERS`]), which many servers read as the method; every MCP message |
//! | Any other | Every call ([`UNKNOWN_CLASS`]) |
//!
//! Every MCP message means `initialize` and `tools/list` too: this build does not read the
//! message, so it cannot tell a read from a call that deletes. An `s3_presign` link is the HTTP
//! call it allows: one with `overwrite` reads as a `DELETE` ([`HTTP_DELETE`]).

use bma_approval::matcher::{HttpMatch, Match};
use bma_approval::{ConsentFromCloud, GateRule, GateSet, Level, Tier};
use bma_vault::managed::SignedGates;

/// The rule that stands in for a sealed class no built-in rule has: every call needs a proof.
pub const UNKNOWN_CLASS: &str = "sealed.unknown-class";
/// The rule that gates an HTTP `DELETE` for a secret sealed with [`DESTROY_CLASS`]: the built-in
/// set only knows destructive SQL.
pub const HTTP_DELETE: &str = "sealed.destroy-http-delete";
/// The rule that gates an HTTP call carrying one of [`METHOD_OVERRIDE_HEADERS`] for a secret
/// sealed with [`DESTROY_CLASS`]: a `POST` the upstream runs as a `DELETE`.
pub const HTTP_OVERRIDE: &str = "sealed.destroy-http-method-override";
/// The rule that gates every MCP message for a secret sealed with [`DESTROY_CLASS`].
pub const MCP_ANY: &str = "sealed.destroy-mcp";
/// The class of destroying data.
pub const DESTROY_CLASS: &str = "destroy_data";
/// The class of production deploys.
pub const DEPLOY_CLASS: &str = "production_deploy";
/// The request headers servers take the method from instead of the request line.
pub const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// The rules a sealed set enforces: the built-in ones of its classes, read for a secret instead
/// of a connection, relayed consent refused. The table is in the module comment.
///
/// The built-in rules ask about the connection (its tags, its environment) and, for a deploy,
/// about the path. Here the person sealed the class into this one secret, so those
/// preconditions are dropped. This is wider than the helper's reading of the same classes
/// (`docs/trust.md`, "Gates"): the helper is told about the connection, the sidecar is not, and
/// a class that silently never matched would be a gate that is not there.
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
            if rule.class == DEPLOY_CLASS {
                rule.matches.http = None;
            }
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
    let kind = |kind: &str| Some(vec![kind.to_owned()]);
    if listed(DESTROY_CLASS) {
        let delete = Match {
            kind: kind("http"),
            effect: Some(vec!["delete".to_owned()]),
            ..Match::default()
        };
        let overridden = Match {
            kind: kind("http"),
            http: Some(HttpMatch {
                header_name_any: Some(METHOD_OVERRIDE_HEADERS.map(str::to_owned).to_vec()),
                ..HttpMatch::default()
            }),
            ..Match::default()
        };
        let mcp = Match {
            kind: kind("mcp"),
            ..Match::default()
        };
        for (id, matches) in [
            (HTTP_DELETE, delete),
            (HTTP_OVERRIDE, overridden),
            (MCP_ANY, mcp),
        ] {
            rules.push(rule(id, DESTROY_CLASS, matches, Level::Consent, Tier::Low));
        }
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
