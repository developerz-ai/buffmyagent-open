//! Signed gates the app cannot lower (plan 104 slice 25, steps 14 and 15).
//!
//! By default the sidecar's gate allows: consent and policy are decided by the app. When a
//! managed secret was sealed with `signed_gates`, this gate runs the helper's matcher and proof
//! verifier (`bma-approval`), fed from the opened envelope instead of local files:
//!
//! | Helper | Here |
//! |---|---|
//! | `gates.json` | The built-in human-required rules whose class the envelope lists. A listed class no built-in rule has gates every call: a set this build cannot read never passes silently |
//! | `pins.json` | The envelope's key fingerprints. A public key arrives with the proof (`approval.keys`, SPKI DER in base64url) and counts only if its SHA-256 is listed |
//! | relayed consent | Never enough: every matching call needs a valid proof |
//! | `consumed.redb` | The key store every replica shares, written by the executor's approval store right after this gate ([`crate::approvals`]) |
//!
//! `signed_gates` comes from the opened envelope only ([`GateInput::signed_gates`]): nothing in
//! the request can strip it. A refusal is `X_HELPER_APPROVAL_REFUSED` with the helper's reasons.
//!
//! Not accepted here: a passkey assertion (the envelope names no origin to check it against, so
//! it is `bad_signature`; a phone's P-256 key signs), and a task-scope proof (its use counter
//! needs a store this build does not have, so it is `missing`).

use std::sync::Arc;

use bma_approval::encoding::b64u_decode;
use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::ledger::{Consumption, Ledger};
use bma_approval::matcher::Match;
use bma_approval::proof::{ProofKind, host_of};
use bma_approval::sealed::Opened;
use bma_approval::sig::{is_p256_spki, key_id};
use bma_approval::{
    ApprovalProof, CallContext, Consent, ConsentFromCloud, Facts, Gate, GateRule, GateSet, Level,
    Pin, PinKey, Pins, Reason, Tier, Verdict,
};
use bma_broker::Refusal;
use bma_exec::message::{Kind, TokenKind};
use bma_exec::{GateCheck, GateInput, GateOutcome};
use bma_resolve::Clock;
use bma_types::Code;
use bma_vault::managed::SignedGates;
use serde_json::Value;

/// The rule that stands in for a sealed class no built-in rule has: every call needs a proof.
pub const UNKNOWN_CLASS: &str = "sealed.unknown-class";
/// The most public keys one approval may carry: one per signature a proof may hold.
pub const MAX_KEYS: usize = bma_approval::approvers::MAX_SIGNATURES;

/// The sidecar's gate. Allows unless the call's secret carries signed gates.
pub struct SignedGate {
    clock: Arc<dyn Clock + Send + Sync>,
}

impl SignedGate {
    /// The gate, reading the time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self { clock }
    }
}

fn refused(reason: Reason) -> Refusal {
    Refusal::from(Code::HelperApprovalRefused)
        .with_cause(reason.as_str())
        .with_meta("reason", reason.as_str())
}

fn token_kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Client => "client",
        TokenKind::Api => "api",
        TokenKind::Agent => "agent",
    }
}

/// What a rule may read about the call in `input`, at `now`: the helper's mapping
/// (`bma-daemon`, `facts.rs`), without the MCP tool name, which no built-in rule reads.
#[must_use]
pub fn facts_of(input: &GateInput<'_>, now: u64) -> Facts {
    let (canonical, request) = (input.canonical, input.request);
    let class = input.sql_class.unwrap_or("unknown");
    let (kind, effect) = match request.connection.kind {
        Kind::Sql => ("sql", Facts::effect_of_sql_class(class)),
        Kind::McpHttp => ("mcp", "write"),
        _ => ("http", Facts::effect_of_method(&canonical.method)),
    };
    let http = (kind != "sql").then(|| {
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
        class: class.to_owned(),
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

/// The rules a sealed set enforces: the built-in ones of its classes, relayed consent refused.
#[must_use]
pub fn gate_set(sealed: &SignedGates) -> GateSet {
    let builtin = GateSet::builtin();
    let listed = |class: &String| sealed.classes().contains(class);
    let mut rules: Vec<GateRule> = builtin
        .rules
        .iter()
        .filter(|rule| listed(&rule.class))
        .cloned()
        .collect();
    let known = |class: &String| builtin.rules.iter().any(|rule| rule.class == *class);
    if !sealed.classes().iter().all(known) {
        rules.push(GateRule {
            id: UNKNOWN_CLASS.to_owned(),
            class: "sealed".to_owned(),
            matches: Match::default(),
            level: Level::Signed,
            tier: Tier::High,
            quorum: 1,
        });
    }
    GateSet {
        rev: builtin.rev,
        rules,
        consent_from_cloud: ConsentFromCloud::Refuse,
    }
}

/// The approval as the app sent it: the proof, and the public keys beside it.
fn split(approval: &Value) -> Result<(ApprovalProof, Vec<String>), Refusal> {
    let bad = || refused(Reason::BadSignature);
    let mut proof = approval.clone();
    let keys = proof
        .as_object_mut()
        .and_then(|object| object.remove("keys"));
    let keys: Vec<String> = match keys {
        None => Vec::new(),
        Some(keys) => serde_json::from_value(keys).map_err(|_| bad())?,
    };
    if keys.len() > MAX_KEYS {
        return Err(bad());
    }
    Ok((serde_json::from_value(proof).map_err(|_| bad())?, keys))
}

/// One pin per listed fingerprint. It holds a key only when the proof brought the public key
/// that hashes to it; any other key the proof brought is dropped. Every listed key is `high`:
/// the person chose it for exactly these calls. The envelope lists keys, not people, so a pin's
/// person is the one its signature names (every built-in rule asks for one approver).
fn pins_of(sealed: &SignedGates, proof: Option<&ApprovalProof>, keys: &[String]) -> Pins {
    let pins = sealed
        .approver_keys_sha256()
        .iter()
        .map(|listed| {
            let spki = keys.iter().find(|key| {
                b64u_decode(key).is_some_and(|der| is_p256_spki(&der) && key_id(&der) == *listed)
            });
            let user = proof
                .and_then(|proof| proof.signatures.iter().find(|sig| sig.key == *listed))
                .map(|sig| sig.user.clone())
                .unwrap_or_default();
            Pin {
                device: listed.clone(),
                user,
                name: String::new(),
                keys: spki
                    .map(|spki| PinKey {
                        tier: Tier::High,
                        spki: spki.clone(),
                    })
                    .into_iter()
                    .collect(),
                hpke: None,
                added_by: "sealed".to_owned(),
                revoked_at: None,
                suspended: false,
                last_nonces: Vec::new(),
            }
        })
        .collect();
    Pins {
        pins,
        origins: Vec::new(),
        rp_id: String::new(),
    }
}

/// The proof is verified here and spent in the shared store by the executor right after: this
/// ledger has seen nothing and keeps nothing.
struct SpentByExecutor;

impl Ledger for SpentByExecutor {
    fn seen(&self, _key: &str) -> Result<bool, bma_approval::Refusal> {
        Ok(false)
    }

    fn uses(&self, _key: &str) -> Result<u32, bma_approval::Refusal> {
        Ok(0)
    }

    fn commit(&self, _consumption: &Consumption) -> Result<(), bma_approval::Refusal> {
        Ok(())
    }
}

impl GateCheck for SignedGate {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        // No signed gates: the app decided, as before.
        let Some(sealed) = input.signed_gates else {
            return Ok(GateOutcome::default());
        };
        let now = self.clock.now();
        let facts = facts_of(input, now);
        let (proof, keys) = match input.approval {
            None => (None, Vec::new()),
            Some(approval) => split(approval).map(|(proof, keys)| (Some(proof), keys))?,
        };
        let pins = pins_of(sealed, proof.as_ref(), &keys);
        let gate = Gate::new(Opened::Ok(pins), Opened::Ok(gate_set(sealed)));
        let gated = gate.requirement(&facts).is_some();
        if gated && proof.as_ref().is_some_and(|p| p.kind == ProofKind::Task) {
            return Err(refused(Reason::Missing));
        }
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
        let verdict = gate
            .check(&call, &SpentByExecutor, now)
            .map_err(|refusal| match refusal.reason {
                Some(reason) => refused(reason),
                None => Refusal::from(refusal.code),
            })?;
        Ok(GateOutcome {
            matched: !matches!(verdict, Verdict::Ungated),
        })
    }
}
