//! The gate check an executor runs after it has built the canonical request and before it sends
//! anything (`104/09` step 7 and 7b). `104/09`'s `GateCheck` hook calls [`Gate::check`].
//!
//! | Matched rules need | Call | Enough |
//! |---|---|---|
//! | nothing (no rule matched) | any | allowed at once, no prompt, no delay |
//! | `consent` | `client` token, attended, `confirmed_by_user`, set honours consent | the relayed claim |
//! | `consent` | anything else, every `agent` token | a valid `ApprovalProof` |
//! | `signed` | any | a valid `ApprovalProof` |
//!
//! Not enough: refused at once with `X_HELPER_APPROVAL_REFUSED`. Never waits: silence never
//! approves.

use bma_canon::CanonicalRequest;

use crate::eval::reads_tool;
use crate::facts::Facts;
use crate::gates::{ConsentFromCloud, GateRule, GateSet, Level, Requirement};
use crate::ledger::Ledger;
use crate::matcher::Match;
use crate::pins::{Pins, Tier};
use crate::proof::{ApprovalProof, Released, verify};
use crate::reason::{Reason, Refusal};
use crate::sealed::Opened;

/// The relayed consent claim (`ExecRequest.consent`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Consent {
    /// The person confirmed this call in their client.
    pub confirmed_by_user: bool,
    /// A person is at the client.
    pub attended: bool,
}

/// One call, as the executor is about to send it.
#[derive(Clone, Copy, Debug)]
pub struct CallContext<'a> {
    /// Rebuilt from what will be sent, never taken from the cloud.
    pub request: &'a CanonicalRequest,
    /// `ExecRequest.id`.
    pub exec_id: &'a str,
    /// What rules may read.
    pub facts: &'a Facts,
    /// `client`, `api` or `agent`.
    pub token_kind: &'a str,
    /// The OAuth client, if any.
    pub client: Option<&'a str>,
    /// The relayed claim.
    pub consent: Consent,
    /// The proof, if the cloud sent one.
    pub approval: Option<&'a ApprovalProof>,
}

/// Why a call may go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No rule matched.
    Ungated,
    /// A `consent` rule matched and the relayed claim is enough.
    Consented(Vec<String>),
    /// A valid proof released it; its nonce and id are consumed.
    Approved(Vec<String>),
}

/// The rule that stands in for a gate file that failed its MAC: every call needs a `high` proof.
pub const UNREADABLE_GATES: &str = "local.gates-unreadable";

/// The trust roots of one enrolment, as loaded.
#[derive(Clone, Debug)]
pub struct Gate {
    /// `None` when `pins.json` failed its MAC.
    pins: Option<Pins>,
    /// `None` when `gates.json` failed its MAC.
    gates: Option<GateSet>,
}

impl Gate {
    /// From the loaded files. No pin file is an empty store; no gate file is the built-in set.
    #[must_use]
    pub fn new(pins: Opened<Pins>, gates: Opened<GateSet>) -> Self {
        let pins = match pins {
            Opened::Ok(pins) => Some(pins),
            Opened::Missing => Some(Pins::default()),
            Opened::Tampered => None,
        };
        let gates = match gates {
            Opened::Ok(gates) => Some(gates),
            Opened::Missing => Some(GateSet::builtin()),
            Opened::Tampered => None,
        };
        Self { pins, gates }
    }

    /// The pins, unless the file was tampered with.
    #[must_use]
    pub const fn pins(&self) -> Option<&Pins> {
        self.pins.as_ref()
    }

    /// The gate set, unless the file was tampered with.
    #[must_use]
    pub const fn gates(&self) -> Option<&GateSet> {
        self.gates.as_ref()
    }

    /// Whether a rule asks which tool a call runs. A set that cannot be read may hold one.
    #[must_use]
    pub fn reads_tools(&self) -> bool {
        self.gates
            .as_ref()
            .is_none_or(|gates| gates.rules.iter().any(|rule| reads_tool(&rule.matches)))
    }

    /// What the call needs, or `None` for an ungated call.
    #[must_use]
    pub fn requirement(&self, facts: &Facts) -> Option<Requirement> {
        match &self.gates {
            Some(gates) => gates.requirement(facts),
            None => GateSet::strictest(&[&GateRule {
                id: UNREADABLE_GATES.to_owned(),
                class: "local".to_owned(),
                matches: Match::default(),
                level: Level::Signed,
                tier: Tier::High,
                quorum: 1,
            }]),
        }
    }

    /// Decides one call and, for a proof, consumes it in `ledger` before answering.
    ///
    /// # Errors
    ///
    /// `X_HELPER_APPROVAL_REFUSED` with its reason.
    pub fn check(
        &self,
        call: &CallContext<'_>,
        ledger: &dyn Ledger,
        now: u64,
    ) -> Result<Verdict, Refusal> {
        let Some(requirement) = self.requirement(call.facts) else {
            return Ok(Verdict::Ungated);
        };
        // A pin file that failed its MAC refuses every gated call, consent rows included.
        if self.pins.is_none() {
            return Err(Refusal::approval(Reason::NoApprover));
        }
        let honours = self
            .gates
            .as_ref()
            .is_some_and(|gates| gates.consent_from_cloud == ConsentFromCloud::Honour);
        // The token kind arrives twice (the call and the rule facts); consent needs both to say
        // `client`, so two sources that disagree can only ask for a proof.
        let one_kind = call
            .facts
            .token_kind
            .as_deref()
            .is_none_or(|kind| kind == call.token_kind);
        let consented = requirement.level == Level::Consent
            && honours
            && one_kind
            && call.token_kind == "client"
            && call.consent.attended
            && call.consent.confirmed_by_user;
        if consented {
            return Ok(Verdict::Consented(requirement.rules));
        }
        let pins = self
            .pins
            .as_ref()
            .filter(|pins| pins.has_active())
            .ok_or(Refusal::approval(Reason::NoApprover))?;
        let proof = call.approval.ok_or(Refusal::approval(Reason::Missing))?;
        let released = Released {
            request: call.request,
            exec_id: call.exec_id,
            client: call.client,
        };
        let consumption = verify(proof, released, &requirement, pins, ledger, now)?;
        ledger.commit(&consumption)?;
        Ok(Verdict::Approved(requirement.rules))
    }
}
