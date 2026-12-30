//! `meta` of a result, and how a refusal carries it. Part of [`ExecResult`](crate::ExecResult) v1:
//! `result.rs` re-exports it.

use bma_broker::Refusal;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `meta` of a result: what a caller acts on after a refusal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultMeta {
    /// The pool was full: the call was not sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pool: bool,
    /// The connection's breaker is open: the call was not sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub breaker: bool,
    /// When to try again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Whether anything of a refused call was written upstream. `true`: a request or a statement
    /// was, or was about to be, so it may have run. `false`: none was, whatever the code; a token
    /// refreshed for the call, or a login to its database, is not the call. Absent when it is not
    /// known: the call was refused before it was admitted (malformed, expired, or an id that ran
    /// before), or by an executor that does not say. Read it as `true` then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<bool>,
    /// Whose body passed the cap (`X_HOST_RESPONSE_TOO_LARGE`): `request`, the call's own, which
    /// was not sent. Absent: the upstream's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<String>,
    /// Why a step did not run, or ran before: `deadline`, `dependency`, `stop_on_error`,
    /// `not_sent` (refused before anything was sent: a resend runs it), `recorded`; on a recorded
    /// result, `body_not_kept` (its body or SQL result was too large to keep for a later fill); on
    /// a refusal of an approved call, `approval_spent` (ask the person to approve again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `X_HELPER_UNSUPPORTED` because the place this executor runs lacks a capability: the row
    /// of `proto/capabilities.v1.json` that refused (104/23).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// A sealed form's field or one-time code the call named where no rule writes it (104/27):
    /// its name, never a value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The kind of place `field` was named in: `body`, `header`, `json`, `query_name`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// The places `field` may be named in (`header:authorization`, `json:/auth/token`), or
    /// `none`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// The place a sealed form's rule could not be written to, or that two rules write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
}

impl ResultMeta {
    /// True when nothing is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The facts a refusal's meta carries that a caller can act on: the members of this type but
    /// `reason`.
    #[must_use]
    pub fn of(refusal: &Refusal) -> Self {
        let mut meta = Self::default();
        for (name, value) in &refusal.meta {
            match *name {
                "pool" => meta.pool = value == "true",
                "breaker" => meta.breaker = value == "true",
                "retry_after_ms" => meta.retry_after_ms = value.parse().ok(),
                "sent" => meta.sent = value.parse().ok(),
                "side" => meta.side = Some(value.clone()),
                "capability" => meta.capability = Some(value.clone()),
                "field" => meta.field = Some(value.clone()),
                "at" => meta.at = Some(value.clone()),
                "allowed" => meta.allowed.push(value.clone()),
                "position" => meta.position = Some(value.clone()),
                _ => {}
            }
        }
        meta
    }
}

impl ResultMeta {
    /// The facts as a refusal carries them: what [`ResultMeta::of`] reads back. For an answer
    /// that is made from another's result.
    #[must_use]
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        let flag = |on: bool| on.then(|| "true".to_owned());
        let allowed = self.allowed.iter().cloned().map(Some);
        [
            ("pool", flag(self.pool)),
            ("breaker", flag(self.breaker)),
            (
                "retry_after_ms",
                self.retry_after_ms.map(|ms| ms.to_string()),
            ),
            ("sent", self.sent.map(|sent| sent.to_string())),
            ("side", self.side.clone()),
            ("capability", self.capability.clone()),
            ("field", self.field.clone()),
            ("at", self.at.clone()),
            ("position", self.position.clone()),
        ]
        .into_iter()
        .chain(allowed.map(|place| ("allowed", place)))
        .filter_map(|(name, value)| value.map(|value| (name, value)))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use bma_types::Code;

    use super::*;

    #[test]
    fn a_refusal_made_of_a_results_meta_reads_back_the_same() {
        for sent in [None, Some(false), Some(true)] {
            let meta = ResultMeta {
                breaker: true,
                retry_after_ms: Some(20),
                sent,
                side: Some("request".to_owned()),
                allowed: vec!["header:x-key".to_owned(), "query:key".to_owned()],
                ..ResultMeta::default()
            };
            let mut refusal = Refusal::from(Code::HostTimeout);
            refusal.meta = meta.pairs();
            assert_eq!(ResultMeta::of(&refusal), meta);
        }
    }
}
