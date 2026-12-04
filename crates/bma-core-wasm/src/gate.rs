//! The approval gate in the browser core: `bma_approval::Gate::check`, the same check a helper
//! runs, over trust roots the host passes in, with the host's consumed-nonce store as its
//! ledger. A proof releases one request once; the keys it consumes are written to the host's
//! store before anything is sent.
//!
//! The ledger trait is synchronous and the store is not, so the keys a proof may consume (the
//! request nonce and the request id) are read before the check, and the check runs on that
//! snapshot plus what this worker consumed itself. A task scope counts uses across calls, which
//! a snapshot cannot hold safely: its proofs are refused here (fail closed) until the store can
//! count (105/21).

use std::cell::RefCell;

use bma_approval::facts::{ConnectionFacts, HttpFacts};
use bma_approval::ledger::{CLOCK_SKEW, Consumption, Ledger};
use bma_approval::sealed::Opened;
use bma_approval::{ApprovalProof, CallContext, Consent, Facts, Gate, GateSet, Pins, Reason};
use bma_broker::{BoundUrl, Refusal};
use bma_canon::CanonicalRequest;
use bma_exec::message::{ExecRequest, TokenKind};
use bma_types::Code;

use crate::Inner;

/// The trust roots, as the host loaded them: pins and gate set, or the built-in set.
pub(crate) fn trust(pins: Option<Pins>, gates: Option<GateSet>) -> Gate {
    Gate::new(
        pins.map_or(Opened::Missing, Opened::Ok),
        gates.map_or(Opened::Missing, Opened::Ok),
    )
}

fn refused(reason: Reason) -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause(reason.as_str())
        .with_meta("reason", reason.as_str())
}

fn from_approval(refusal: bma_approval::Refusal) -> Refusal {
    refusal.reason.map_or(Refusal::from(refusal.code), refused)
}

const fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// What a rule may read about an `http` call: the facts a helper derives itself, plus the
/// relayed ones that may only add a match. A safe method about to send a body is a write, and
/// the header names are the caller's and those the secret will write, `_` read as `-`.
fn facts_of(call: &Gated<'_>, now: u64) -> Facts {
    let (request, url, method, tags) = (call.request, call.url, call.method, call.tags);
    let mut header_names: Vec<String> = call
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .chain(call.reserved.iter().map(String::as_str))
        .map(|name| name.to_ascii_lowercase().replace('_', "-"))
        .collect();
    header_names.sort_unstable();
    header_names.dedup();
    Facts {
        kind: "http".to_owned(),
        effect: Facts::effect_of_http(method, call.body).to_owned(),
        http: Some(HttpFacts {
            method: method.to_owned(),
            host: url.host().to_string(),
            path: url.path().to_owned(),
            header_names,
        }),
        secret_tags: tags.to_vec(),
        at: now,
        token_kind: Some(token_kind(request.actor.token_kind).to_owned()),
        connection: Some(ConnectionFacts {
            id: request.connection.id.to_string(),
            kind: "http".to_owned(),
            tags: Vec::new(),
            environment: "unknown".to_owned(),
        }),
        project: Some(request.project.id.clone()),
        agent_definition: request.actor.agent.clone(),
        tainted: request.session_tainted || request.tainted_input,
        ..Facts::default()
    }
}

/// The ledger the check runs on: keys the store already holds, then what the check commits.
struct Snapshot {
    stored: bool,
    keys: Vec<String>,
    committed: RefCell<Option<Consumption>>,
}

impl Ledger for Snapshot {
    fn seen(&self, key: &str) -> Result<bool, bma_approval::Refusal> {
        Ok(self.stored && self.keys.iter().any(|known| known == key))
    }

    fn uses(&self, _key: &str) -> Result<u32, bma_approval::Refusal> {
        Ok(0)
    }

    fn commit(&self, consumption: &Consumption) -> Result<(), bma_approval::Refusal> {
        if consumption.task.is_some() {
            return Err(bma_approval::Refusal::approval(Reason::Replayed));
        }
        *self.committed.borrow_mut() = Some(consumption.clone());
        Ok(())
    }
}

/// One call, as the gate sees it.
pub(crate) struct Gated<'a> {
    pub request: &'a ExecRequest,
    pub canonical: &'a CanonicalRequest,
    pub url: &'a BoundUrl,
    pub method: &'a str,
    /// The body about to be sent.
    pub body: &'a [u8],
    /// The caller's headers about to be sent.
    pub headers: &'a [(String, String)],
    /// The headers the secret's injection or form rules write.
    pub reserved: &'a [String],
    pub tags: &'a [String],
}

/// Decides `call` and spends its proof in the host's store. Answers whether a rule matched.
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` with its reason; `X_BROKER_REQUEST_REPLAYED` when the store does
/// not take the spent keys.
pub(crate) async fn check(core: &Inner, call: &Gated<'_>, now: u64) -> Result<bool, Refusal> {
    let request = call.request;
    let proof: Option<ApprovalProof> = match &request.approval {
        None => None,
        Some(value) => {
            Some(serde_json::from_value(value.clone()).map_err(|_| refused(Reason::BadSignature))?)
        }
    };
    let keys = vec![
        Consumption::nonce_key(&call.canonical.nonce),
        Consumption::id_key(&request.id),
    ];
    let stored = proof.is_some() && core.host.consumed(&keys).await;
    let ledger = Snapshot {
        stored,
        keys,
        committed: RefCell::new(None),
    };
    let facts = facts_of(call, now);
    let context = CallContext {
        request: call.canonical,
        exec_id: &request.id,
        facts: &facts,
        token_kind: token_kind(request.actor.token_kind),
        client: request.actor.client.as_deref(),
        consent: Consent {
            confirmed_by_user: request.consent.confirmed_by_user,
            attended: request.consent.attended,
        },
        approval: proof.as_ref(),
    };
    let verdict = core
        .gate
        .check(&context, &ledger, now)
        .map_err(from_approval)?;
    let matched = !matches!(verdict, bma_approval::Verdict::Ungated);
    // A proof sent with a call that did not need it is spent all the same, as on a helper.
    let spent = ledger.committed.into_inner().or_else(|| {
        proof.as_ref().map(|_| Consumption {
            once: vec![Consumption::nonce_key(&call.canonical.nonce)],
            until: call.canonical.exp.saturating_add(CLOCK_SKEW),
            task: None,
        })
    });
    if let Some(spent) = spent {
        // Claimed here, with no await since the check: a second call in flight with the same
        // proof finds the keys taken.
        if !core.claim(&spent.once, spent.until, now) {
            return Err(refused(Reason::Replayed));
        }
        core.host
            .consume(&spent.once, spent.until)
            .await
            .map_err(Refusal::from)?;
    }
    Ok(matched)
}
