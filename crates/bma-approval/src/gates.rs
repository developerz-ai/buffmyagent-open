//! The local gate set, `gates.json`: `{ rev, rules, consent_from_cloud }`. Changed only by a
//! pinned `high` signature, an additive unsigned config, or local access ([`crate::change`]).
//!
//! The default set at enrolment is the human-required part of `106/05`'s catalog. Until 106
//! publishes it, [`GateSet::builtin`] is a copy of those three classes under the catalog's own
//! ids; enrolment then copies 106's set by hash from `packages/domain`.
//!
//! A rule keyed on a relayed fact (a connection tag, the environment) holds only while the cloud
//! relays it honestly. So each such built-in rule has a sibling keyed on the sealed item's own tags,
//! which the cloud cannot change (`docs/trust.md`).

use serde::{Deserialize, Serialize};

use crate::encoding::{jcs, sha256_hex};
use crate::facts::Facts;
use crate::matcher::{ConnectionMatch, HttpMatch, Match, SqlMatch};
use crate::pins::Tier;

/// The most approvers a rule may ask for (`106/01` `quorumMax` on `team`).
pub const MAX_QUORUM: u8 = 5;
/// The most rules a set may hold (`106/01` `rulesPerOrg`).
pub const MAX_RULES: usize = 200;
/// 2^53 - 1: the largest integer every JCS implementation reads exactly.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// What a matching call needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// An attended client's relayed `confirmed_by_user` is enough, when the set honours it.
    Consent,
    /// Always a valid `ApprovalProof`.
    Signed,
}

/// Whether relayed consent counts (`buffmyagent gates strict on` sets `refuse`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentFromCloud {
    /// A `consent` rule trusts the cloud's relay of the flag.
    Honour,
    /// Every matching call needs a proof.
    Refuse,
}

/// One gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRule {
    /// Catalog id, `<family>.<name>` (`destroy.sql`).
    pub id: String,
    /// Gate class: `payment`, `production_deploy`, `destroy_data`, or a person's own. A task
    /// scope names it, and a payment is never released by a task scope.
    pub class: String,
    /// When it applies.
    #[serde(rename = "match")]
    pub matches: Match,
    /// What it needs.
    pub level: Level,
    /// The lowest key tier that releases it. `high` marks a high-risk rule.
    pub tier: Tier,
    /// Distinct people, 1 to [`MAX_QUORUM`].
    pub quorum: u8,
}

/// `gates.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateSet {
    /// Strictly increasing on every applied change.
    pub rev: u64,
    /// The rules, in order.
    pub rules: Vec<GateRule>,
    /// Whether relayed consent counts.
    pub consent_from_cloud: ConsentFromCloud,
}

/// What the matched rules of one call need together: the strictest of each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    /// The ids of the rules that matched.
    pub rules: Vec<String>,
    /// The classes of the rules that matched.
    pub classes: Vec<String>,
    /// The highest level.
    pub level: Level,
    /// The highest tier.
    pub tier: Tier,
    /// The largest quorum.
    pub quorum: u8,
}

impl Requirement {
    /// A task scope may release this: one rule matched (a scope names one rule, so it cannot
    /// release a call another rule also gates), no payment, no high-risk rule, quorum one
    /// (contracts "Settled conflicts").
    #[must_use]
    pub fn allows_task_scope(&self) -> bool {
        self.rules.len() == 1
            && self.tier < Tier::High
            && self.quorum <= 1
            && !self.classes.iter().any(|c| c == "payment")
    }
}

/// Why a gate set is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the gate set breaks rule `{0}`")]
pub struct InvalidSet(pub &'static str);

impl GateSet {
    /// The built-in copy of the human-required catalog: money movement, production deploys,
    /// destroying data, under `106/05`'s ids.
    #[must_use]
    pub fn builtin() -> Self {
        let words = |list: &[&str]| Some(list.iter().map(|word| (*word).to_owned()).collect());
        let not_read = words(&["write", "delete"]);
        let rule = |id: &str, class: &str, matches: Match, tier: Tier| GateRule {
            id: id.to_owned(),
            class: class.to_owned(),
            matches,
            level: Level::Consent,
            tier,
            quorum: 1,
        };
        let payment = Match {
            effect: not_read.clone(),
            connection: Some(ConnectionMatch {
                tags_any: words(&["payments"]),
                ..ConnectionMatch::default()
            }),
            ..Match::default()
        };
        let deploy_path = Some(HttpMatch {
            segment_any: words(&[
                "deploy",
                "deploys",
                "deployment",
                "deployments",
                "release",
                "releases",
                "rollback",
                "promote",
            ]),
            ..HttpMatch::default()
        });
        let deploy = Match {
            effect: not_read.clone(),
            connection: Some(ConnectionMatch {
                environment: words(&["production"]),
                ..ConnectionMatch::default()
            }),
            http: deploy_path.clone(),
            ..Match::default()
        };
        let payment_sealed = Match {
            effect: not_read.clone(),
            secret_tags_any: words(&["payments"]),
            ..Match::default()
        };
        let deploy_sealed = Match {
            effect: not_read,
            secret_tags_any: words(&["production"]),
            http: deploy_path,
            ..Match::default()
        };
        let destroy = Match {
            sql: Some(SqlMatch {
                classes: words(&["destructive", "unknown"]),
                ..SqlMatch::default()
            }),
            ..Match::default()
        };
        Self {
            rev: 1,
            rules: vec![
                rule("payment.tagged", "payment", payment, Tier::High),
                rule(
                    "payment.secret-tagged",
                    "payment",
                    payment_sealed,
                    Tier::High,
                ),
                rule(
                    "deploy.generic-path",
                    "production_deploy",
                    deploy,
                    Tier::Low,
                ),
                rule(
                    "deploy.secret-tagged",
                    "production_deploy",
                    deploy_sealed,
                    Tier::Low,
                ),
                rule("destroy.sql", "destroy_data", destroy, Tier::Low),
            ],
            consent_from_cloud: ConsentFromCloud::Honour,
        }
    }

    /// SHA-256 of the set's JCS, 64 hex: what `bma.gate-change.v1` signs and `status` reports.
    #[must_use]
    pub fn sha256(&self) -> String {
        jcs(self)
            .map(|bytes| sha256_hex(&bytes))
            .unwrap_or_default()
    }

    /// Checks every rule.
    ///
    /// # Errors
    ///
    /// Duplicate ids, a quorum out of range, too many rules, or a match that breaks its bounds.
    pub fn validate(&self) -> Result<(), InvalidSet> {
        if self.rules.len() > MAX_RULES {
            return Err(InvalidSet("rules"));
        }
        // JCS reads numbers as doubles: above 2^53 two values share one hash. `rev` must also
        // leave room to increase, or no signed change could ever apply again.
        if self.rev >= MAX_SAFE_INTEGER {
            return Err(InvalidSet("rev"));
        }
        let mut ids: Vec<&str> = self.rules.iter().map(|rule| rule.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != self.rules.len() {
            return Err(InvalidSet("duplicate id"));
        }
        for rule in &self.rules {
            if rule.id.is_empty() || rule.class.is_empty() {
                return Err(InvalidSet("id"));
            }
            if rule.quorum == 0 || rule.quorum > MAX_QUORUM {
                return Err(InvalidSet("quorum"));
            }
            rule.matches.validate().map_err(|_| InvalidSet("match"))?;
        }
        Ok(())
    }

    /// What the call needs, or `None` when no rule matches.
    #[must_use]
    pub fn requirement(&self, facts: &Facts) -> Option<Requirement> {
        let matched: Vec<&GateRule> = self
            .rules
            .iter()
            .filter(|rule| facts.matches(&rule.matches))
            .collect();
        Self::strictest(&matched)
    }

    pub(crate) fn strictest(matched: &[&GateRule]) -> Option<Requirement> {
        let first = matched.first()?;
        Some(Requirement {
            rules: matched.iter().map(|rule| rule.id.clone()).collect(),
            classes: matched.iter().map(|rule| rule.class.clone()).collect(),
            level: matched
                .iter()
                .map(|rule| rule.level)
                .max()
                .unwrap_or(first.level),
            tier: matched
                .iter()
                .map(|rule| rule.tier)
                .max()
                .unwrap_or(first.tier),
            quorum: matched
                .iter()
                .map(|rule| rule.quorum)
                .max()
                .unwrap_or(first.quorum),
        })
    }
}
