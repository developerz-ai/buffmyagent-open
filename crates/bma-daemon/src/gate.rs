//! The executor's gate on a helper: `bma_exec::GateCheck` answered by `bma_approval::Gate::check`
//! over the trust files as they are on disk at that moment, and the approval store that agrees
//! with the ledger the gate writes.
//!
//! | Step | Who |
//! |---|---|
//! | Pins and gates re-read for every call, so a change or a tampered file counts at once | [`LocalGate`] |
//! | Facts: the executor's own (kind, effect, method, host, path, SQL class, sealed tags), plus the relayed token kind, project, agent and taint, which may only add a match | [`facts_of`] |
//! | A proof that released the call: its nonce and the request id are committed to `consumed.redb` by `Gate::check` | `bma-approval` |
//! | A proof sent with a call it did not need: its nonce is committed here, so it is spent either way | [`LocalGate`] |
//! | `ApprovalStore::consume`: passes only when the gate committed that nonce, never consumes twice and never skips | [`LedgerApprovals`] |
//!
//! Known gaps, all toward more gating: header names, the SQL statement kind and objects are not
//! in `GateInput`, so a rule on them sees them empty; an SQL statement counts as unbounded.

use std::sync::Arc;

use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::ledger::{CLOCK_SKEW, Consumption, Ledger};
use bma_approval::proof::host_of;
use bma_approval::{ApprovalProof, CallContext, Consent, Facts, Reason, Verdict};
use bma_broker::Refusal;
use bma_exec::message::TokenKind;
use bma_exec::{ApprovalStore, GateCheck, GateInput, GateOutcome};
use bma_resolve::Clock;
use bma_types::{Code, OrgId};

use crate::trust::Trust;

/// The gate of one enrolment.
pub struct LocalGate {
    trust: Arc<Trust>,
    org: OrgId,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl LocalGate {
    /// The gate over `trust`, for calls of `org` only.
    #[must_use]
    pub fn new(trust: Arc<Trust>, org: OrgId, clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self { trust, org, clock }
    }
}

fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// An approval refusal as the executor answers it: the reason in `cause` (an `ExecResult` keeps
/// only the cause) and in `meta.reason`.
fn refused(reason: Reason) -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause(reason.as_str())
        .with_meta("reason", reason.as_str())
}

fn from_approval(refusal: bma_approval::Refusal) -> Refusal {
    match refusal.reason {
        Some(reason) => refused(reason),
        None => Refusal::from(refusal.code),
    }
}

/// What a rule may read about the call in `input`, at `now`.
#[must_use]
pub fn facts_of(input: &GateInput<'_>, now: u64) -> Facts {
    let canonical = input.canonical;
    let request = input.request;
    let (kind, effect) = match (canonical.method.as_str(), input.sql_class) {
        ("SQL", class) => (
            "sql",
            Facts::effect_of_sql_class(class.unwrap_or("unknown")),
        ),
        ("MCP", _) => ("mcp", "write"),
        (method, _) => ("http", Facts::effect_of_method(method)),
    };
    let http = (kind == "http").then(|| {
        let path = canonical
            .url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
            .unwrap_or("/");
        HttpFacts {
            method: canonical.method.clone(),
            host: host_of(&canonical.url)
                .unwrap_or_default()
                .to_ascii_lowercase(),
            path: path.split(['?', '#']).next().unwrap_or("/").to_owned(),
            header_names: Vec::new(),
        }
    });
    let sql = (kind == "sql").then(|| SqlFacts {
        class: input.sql_class.unwrap_or("unknown").to_owned(),
        statement: String::new(),
        objects: Vec::new(),
        unbounded: true,
    });
    Facts {
        kind: kind.to_owned(),
        effect: effect.to_owned(),
        http,
        sql,
        mcp_tool: None,
        secret_tags: input.tags.to_vec(),
        at: now,
        token_kind: Some(token_kind(request.actor.token_kind).to_owned()),
        connection: Some(ConnectionFacts {
            id: request.connection.id.to_string(),
            kind: kind.to_owned(),
            tags: Vec::new(),
            environment: "unknown".to_owned(),
        }),
        project: Some(request.project.id.clone()),
        agent_definition: request.actor.agent.clone(),
        tainted: request.session_tainted || request.tainted_input,
        ..Facts::default()
    }
}

impl GateCheck for LocalGate {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        if input.request.org != self.org {
            return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("org"));
        }
        let now = self.clock.now();
        let proof: Option<ApprovalProof> = match input.approval {
            None => None,
            Some(value) => Some(
                serde_json::from_value(value.clone()).map_err(|_| refused(Reason::BadSignature))?,
            ),
        };
        let facts = facts_of(input, now);
        let call = CallContext {
            request: input.canonical,
            exec_id: &input.request.id,
            facts: &facts,
            token_kind: token_kind(input.request.actor.token_kind),
            client: input.request.actor.client.as_deref(),
            consent: Consent {
                confirmed_by_user: input.consent.confirmed_by_user,
                attended: input.consent.attended,
            },
            approval: proof.as_ref(),
        };
        let gate = self.trust.gate();
        let verdict = gate
            .check(&call, self.trust.ledger(), now)
            .map_err(from_approval)?;
        let approved = matches!(verdict, Verdict::Approved(_));
        if proof.is_some() && !approved {
            // Sent with a call that did not need it: spent all the same, never reusable.
            self.trust
                .ledger()
                .commit(&Consumption {
                    once: vec![Consumption::nonce_key(&input.canonical.nonce)],
                    until: input.canonical.exp.saturating_add(CLOCK_SKEW),
                    task: None,
                })
                .map_err(from_approval)?;
        }
        Ok(GateOutcome {
            matched: !matches!(verdict, Verdict::Ungated),
        })
    }
}

/// The executor's approval store on a helper: the ledger the gate writes.
pub struct LedgerApprovals {
    trust: Arc<Trust>,
    org: OrgId,
}

impl LedgerApprovals {
    /// The store over `trust`, for `org`.
    #[must_use]
    pub fn new(trust: Arc<Trust>, org: OrgId) -> Self {
        Self { trust, org }
    }
}

impl ApprovalStore for LedgerApprovals {
    fn consume(&self, org: OrgId, nonce: &str, _exp: u64) -> Result<(), Code> {
        // The gate ran first and committed this nonce; anything else is refused.
        let seen = self
            .trust
            .ledger()
            .seen(&Consumption::nonce_key(nonce))
            .map_err(|_| Code::HelperApprovalRefused)?;
        if org == self.org && seen {
            Ok(())
        } else {
            Err(Code::HelperApprovalRefused)
        }
    }
}
