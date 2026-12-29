//! The two gates of the parity cases, side by side: the helper's `LocalGate` over a real trust
//! directory holding the built-in rules of the sealed classes, and the sidecar's `SignedGate` fed
//! the same set from an envelope. `Gates::decide` asks both about one probe call.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use bma_approval::sealed::MacKey;
use bma_approval::{ConsentFromCloud, GateSet, Pin, PinKey, Pins, Tier};
use bma_canon::{CanonicalRequest, RequestContext, SecretRole, SecretUse};
use bma_daemon::gate::LocalGate;
use bma_daemon::trust::Trust;
use bma_exec::body_encoding::BodyEncoding;
use bma_exec::{GateCheck, GateInput};
use bma_redteam::testing::{AGENT, Approver, CONNECTION, PROJECT, b64};
use bma_sidecar::gate::SignedGate;
use bma_vault::managed::SignedGates;
use serde_json::{Value, json};

const ORG: &str = "0b9f3a52-6c1d-4e0f-8a7b-1c2d3e4f5a6b";
const NOW: u64 = 1_900_000_000;
pub const CLASSES: [&str; 3] = ["payment", "production_deploy", "destroy_data"];
const TOOL_CALL: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund"}}"#;

struct Fixed;

impl bma_resolve::Clock for Fixed {
    fn now(&self) -> u64 {
        NOW
    }
}

/// One call shape: kind, method, URL (or SQL statement and class), sealed tags.
pub struct Shape {
    pub kind: &'static str,
    pub method: &'static str,
    pub target: &'static str,
    pub sql_class: Option<&'static str>,
    pub tags: &'static [&'static str],
}

pub const fn http(
    method: &'static str,
    target: &'static str,
    tags: &'static [&'static str],
) -> Shape {
    Shape {
        kind: "http",
        method,
        target,
        sql_class: None,
        tags,
    }
}

pub const fn sql(
    statement: &'static str,
    class: &'static str,
    tags: &'static [&'static str],
) -> Shape {
    Shape {
        kind: "sql",
        method: "SQL",
        target: statement,
        sql_class: Some(class),
        tags,
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Approval {
    None,
    ConsentOnly,
    Listed,
    Stranger,
    /// A proof by the listed key for the same call with another plain value in its form.
    Swapped,
}

/// The helper: a trust directory with the approver pinned and the rules of `classes`.
fn helper(dir: &std::path::Path, approver: &Approver, classes: &[&str]) -> LocalGate {
    let key = MacKey::new([5; 32]);
    let trust = Arc::new(Trust::open(dir, key).unwrap());
    let pins = Pins {
        pins: vec![Pin {
            device: approver.key_sha256(),
            user: "person-1".into(),
            name: "phone".into(),
            keys: vec![PinKey {
                tier: Tier::High,
                spki: b64(&approver.spki),
            }],
            hpke: None,
            added_by: "enrolment".into(),
            revoked_at: None,
            suspended: false,
            last_nonces: Vec::new(),
        }],
        origins: Vec::new(),
        rp_id: String::new(),
    };
    let builtin = GateSet::builtin();
    let gates = GateSet {
        rules: builtin
            .rules
            .into_iter()
            .filter(|r| classes.contains(&r.class.as_str()))
            .collect(),
        consent_from_cloud: ConsentFromCloud::Refuse,
        ..builtin
    };
    trust
        .dir()
        .save_pins(trust.key(), trust.ledger(), &pins)
        .unwrap();
    trust
        .dir()
        .save_gates(trust.key(), trust.ledger(), &gates)
        .unwrap();
    LocalGate::new(trust, ORG.parse().unwrap(), Arc::new(Fixed))
}

fn request(n: usize, shape: &Shape, approval: Approval) -> bma_exec::ExecRequest {
    let consent = matches!(approval, Approval::ConsentOnly);
    let call = json!({
        "v": 1, "id": format!("01{n:024}"), "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/web" },
        "actor": { "person": null, "agent": AGENT, "client": null, "run": null,
            "token_kind": if consent { "client" } else { "agent" } },
        "connection": { "id": CONNECTION, "kind": shape.kind, "hosts": [] },
        "request": null,
        "consent": { "confirmed_by_user": consent, "attended": consent },
        "nonce": b64(&(n as u128).to_be_bytes()), "exp": NOW + 300
    });
    bma_exec::parse(&serde_json::to_vec(&call).unwrap()).unwrap()
}

fn canonical(
    request: &bma_exec::ExecRequest,
    shape: &Shape,
    tenant: Option<&str>,
) -> CanonicalRequest {
    let context = RequestContext {
        org: ORG.into(),
        project: PROJECT.into(),
        connection: CONNECTION.into(),
        actor: format!("agent:{AGENT}"),
        run: None,
        nonce: request.nonce.clone(),
        exp: request.exp,
        secrets: Vec::from_iter(tenant.map(|tenant| SecretUse {
            fields: Some(BTreeMap::from([("tenant".to_owned(), tenant.to_owned())])),
            ..SecretUse::new(SecretRole::Connection, CONNECTION.into(), 1)
        })),
    };
    match shape.kind {
        "sql" => bma_canon::sql_request(
            &context,
            "postgres://db.example.com:5432/app",
            shape.target,
            &[],
            None,
        ),
        "mcp_http" => bma_canon::http_request(&context, shape.method, shape.target, &[], TOOL_CALL),
        _ => bma_canon::http_request(&context, shape.method, shape.target, &[], b""),
    }
    .unwrap()
}

/// The proof by `signer`, as the helper reads it, and the sidecar's form with the key beside it.
fn proofs(signer: &Approver, canonical: &CanonicalRequest) -> (Value, Value) {
    let bytes = canonical.canonical_bytes().unwrap();
    let proof = json!({
        "v": 1, "kind": "request", "quorum": 1, "statement": null,
        "canonical": String::from_utf8(bytes.clone()).unwrap(),
        "signatures": [{ "fmt": "p256", "user": "person-1", "key": signer.key_sha256(),
            "sig": b64(&signer.sign(&bytes)) }],
    });
    let mut with_keys = proof.clone();
    with_keys["keys"] = json!([b64(&signer.spki)]);
    (proof, with_keys)
}

/// A decision as both answer it: matched, or the refusal's code and reason.
fn decision(answer: Result<bma_exec::GateOutcome, bma_broker::Refusal>) -> Result<bool, String> {
    answer.map(|outcome| outcome.matched).map_err(|refusal| {
        format!(
            "{} {}",
            refusal.code.as_str(),
            refusal.cause.unwrap_or_default()
        )
    })
}

pub const MODES: [Approval; 4] = [
    Approval::None,
    Approval::ConsentOnly,
    Approval::Listed,
    Approval::Stranger,
];

pub type Decision = Result<bool, String>;

pub struct Gates {
    helper: LocalGate,
    sidecar: SignedGate,
    sealed: SignedGates,
    approver: Approver,
    stranger: Approver,
}

impl Gates {
    pub fn new(dir: &std::path::Path) -> Self {
        Self::sealing(dir, &CLASSES)
    }

    /// Both gates with only `classes` sealed.
    pub fn sealing(dir: &std::path::Path, classes: &[&str]) -> Self {
        let (approver, stranger) = (Approver::new(3), Approver::new(9));
        Self {
            helper: helper(dir, &approver, classes),
            sidecar: SignedGate::new(Arc::new(Fixed)),
            sealed: approver.gates(classes),
            approver,
            stranger,
        }
    }

    /// What the helper and the sidecar decide on probe `n`: `shape`, approved as `mode` says.
    pub fn decide(&self, n: usize, shape: &Shape, mode: Approval) -> (Decision, Decision) {
        let request = request(n, shape, mode);
        let swapped = matches!(mode, Approval::Swapped);
        let sent = canonical(&request, shape, swapped.then_some("tenant-b"));
        let approved = canonical(&request, shape, swapped.then_some("tenant-a"));
        let tags: Vec<String> = shape.tags.iter().map(|t| (*t).to_owned()).collect();
        let signer = match mode {
            Approval::Listed | Approval::Swapped => Some(&self.approver),
            Approval::Stranger => Some(&self.stranger),
            _ => None,
        };
        let (theirs, ours) = signer.map(|by| proofs(by, &approved)).unzip();
        let body = (shape.kind == "mcp_http").then_some(TOOL_CALL);
        let input = |approval, signed| GateInput {
            request: &request,
            canonical: &sent,
            tags: &tags,
            consent: &request.consent,
            approval,
            sql_class: shape.sql_class,
            list_hash: None,
            body,
            signed_gates: signed,
            header_names: &[],
            encoding: BodyEncoding::Plain,
        };
        let on_helper = decision(self.helper.check(&input(theirs.as_ref(), None)));
        let on_sidecar = decision(
            self.sidecar
                .check(&input(ours.as_ref(), Some(&self.sealed))),
        );
        (on_helper, on_sidecar)
    }
}
