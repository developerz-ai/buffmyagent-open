//! Keys, pins, requests and proofs every contract test builds on. Every value is made up.
#![allow(dead_code)]

use std::path::PathBuf;

use bma_approval::approvers::{Format, Signature};
use bma_approval::consumed::Consumed;
use bma_approval::encoding::{b64u, jcs, sha256, sha256_hex};
use bma_approval::facts::{ConnectionFacts, HttpFacts, SqlFacts};
use bma_approval::proof::ProofKind;
use bma_approval::sig::key_id;
use bma_approval::webauthn::challenge;
use bma_approval::{ApprovalProof, CallContext, Consent, Facts, Pin, PinKey, Pins, Tier};
use bma_canon::{CanonicalRequest, RequestContext, http_request};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as EcdsaSignature, SigningKey};
use p256::pkcs8::EncodePublicKey;

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const RUN: &str = "0192f0c0-5555-7000-8000-000000000005";
pub const HELPER: &str = "hlp_01jabcdefghjkmnpqrstvwxyz0";
pub const ORIGIN: &str = "https://app.example.com";
pub const RP_ID: &str = "app.example.com";
/// The clock of every test: well before `EXP`.
pub const NOW: u64 = 1_893_455_000;
pub const EXP: u64 = 1_893_456_000;
pub const URL: &str = "https://api.example.com/v1/charges";

/// One approver device with one key.
pub struct Approver {
    pub key: SigningKey,
    pub spki: Vec<u8>,
    pub user: String,
    pub device: String,
}

impl Approver {
    pub fn new(seed: u8, user: &str) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap().into_vec();
        Self {
            key,
            spki,
            user: user.to_owned(),
            device: format!("device-{seed}"),
        }
    }

    pub fn id(&self) -> String {
        key_id(&self.spki)
    }

    pub fn pin(&self, tier: Tier) -> Pin {
        Pin {
            device: self.device.clone(),
            user: self.user.clone(),
            name: format!("{}'s device", self.user),
            keys: vec![PinKey {
                tier,
                spki: b64u(&self.spki),
            }],
            hpke: None,
            added_by: "pair".to_owned(),
            revoked_at: None,
            suspended: false,
            last_nonces: Vec::new(),
        }
    }

    /// A phone's signature: ECDSA over the bytes themselves.
    pub fn p256(&self, message: &[u8]) -> Signature {
        let signature: EcdsaSignature = self.key.sign(message);
        Signature {
            fmt: Format::P256,
            user: self.user.clone(),
            key: self.id(),
            nonce32: None,
            authenticator_data: None,
            client_data_json: None,
            sig: b64u(signature.to_der().as_bytes()),
        }
    }

    /// A passkey assertion over the step-up challenge of `message`'s hash, with knobs to break it.
    pub fn webauthn(&self, message: &[u8], knobs: &Knobs) -> Signature {
        let nonce = [7_u8; 32];
        let digest = knobs.digest.clone().unwrap_or_else(|| sha256_hex(message));
        let user = knobs.user.clone().unwrap_or_else(|| self.user.clone());
        let client = format!(
            r#"{{"type":"{}","challenge":"{}","origin":"{}","crossOrigin":{}}}"#,
            knobs.kind.as_deref().unwrap_or("webauthn.get"),
            b64u(&challenge(&nonce, digest.as_bytes(), &user)),
            knobs.origin.as_deref().unwrap_or(ORIGIN),
            knobs.cross_origin,
        );
        let mut data = sha256(knobs.rp_id.as_deref().unwrap_or(RP_ID).as_bytes()).to_vec();
        data.push(knobs.flags.unwrap_or(0x05));
        data.extend_from_slice(&[0, 0, 0, 1]);
        let mut signed = data.clone();
        signed.extend_from_slice(&sha256(client.as_bytes()));
        let signature: EcdsaSignature = self.key.sign(&signed);
        Signature {
            fmt: Format::Webauthn,
            user: self.user.clone(),
            key: self.id(),
            nonce32: Some(b64u(&nonce)),
            authenticator_data: Some(b64u(&data)),
            client_data_json: Some(b64u(client.as_bytes())),
            sig: b64u(signature.to_der().as_bytes()),
        }
    }
}

/// What to break in a passkey assertion.
#[derive(Default)]
pub struct Knobs {
    pub origin: Option<String>,
    pub rp_id: Option<String>,
    pub flags: Option<u8>,
    pub digest: Option<String>,
    pub user: Option<String>,
    pub kind: Option<String>,
    pub cross_origin: bool,
}

pub fn pins(entries: &[(&Approver, Tier)]) -> Pins {
    Pins {
        pins: entries.iter().map(|(who, tier)| who.pin(*tier)).collect(),
        origins: vec![ORIGIN.to_owned()],
        rp_id: RP_ID.to_owned(),
    }
}

pub fn context(nonce: &str) -> RequestContext {
    RequestContext {
        org: ORG.to_owned(),
        project: PROJECT.to_owned(),
        connection: CONNECTION.to_owned(),
        actor: "agent:0192f0c0-4444-7000-8000-000000000004".to_owned(),
        run: Some(RUN.to_owned()),
        nonce: nonce.to_owned(),
        exp: EXP,
        fields: std::collections::BTreeMap::new(),
    }
}

/// A `POST` with `body`, nonce 0.
pub fn post(body: &[u8]) -> CanonicalRequest {
    post_with(body, "AAAAAAAAAAAAAAAAAAAAAA")
}

pub fn post_with(body: &[u8], nonce: &str) -> CanonicalRequest {
    http_request(&context(nonce), "POST", URL, &[], body).unwrap()
}

pub fn request_proof(request: &CanonicalRequest, signatures: Vec<Signature>) -> ApprovalProof {
    ApprovalProof {
        v: 1,
        kind: ProofKind::Request,
        canonical: request.canonical_text().unwrap(),
        statement: None,
        signatures,
        quorum: 1,
    }
}

/// An HTTP write to a connection tagged `payments`: the built-in `payment.tagged` matches.
pub fn payment_facts() -> Facts {
    Facts {
        kind: "http".to_owned(),
        effect: "write".to_owned(),
        http: Some(HttpFacts {
            method: "POST".to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1/charges".to_owned(),
            header_names: Vec::new(),
        }),
        at: NOW,
        token_kind: Some("agent".to_owned()),
        connection: Some(ConnectionFacts {
            id: CONNECTION.to_owned(),
            kind: "http".to_owned(),
            tags: vec!["payments".to_owned()],
            environment: "production".to_owned(),
        }),
        ..Facts::default()
    }
}

/// A SQL statement of `class`: `destructive` and `unknown` meet `destroy.sql`.
pub fn sql_facts(class: &str, statement: &str) -> Facts {
    Facts {
        kind: "sql".to_owned(),
        effect: Facts::effect_of_sql_class(class).to_owned(),
        sql: Some(SqlFacts {
            class: class.to_owned(),
            statement: statement.to_owned(),
            objects: vec!["users".to_owned()],
            unbounded: true,
        }),
        at: NOW,
        token_kind: Some("agent".to_owned()),
        ..Facts::default()
    }
}

/// A call as an agent token makes it, with `proof`.
pub fn call<'a>(
    request: &'a CanonicalRequest,
    facts: &'a Facts,
    proof: Option<&'a ApprovalProof>,
) -> CallContext<'a> {
    CallContext {
        request,
        exec_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
        facts,
        token_kind: "agent",
        client: None,
        consent: Consent::default(),
        approval: proof,
    }
}

/// A fresh ledger file under the test target directory. A counter keeps two tests of one binary
/// apart even when they pass the same name.
pub fn ledger(name: &str) -> (Consumed, PathBuf) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = scratch(&format!("{name}-{serial}.redb"));
    let _ = std::fs::remove_file(&path);
    (Consumed::open(&path).unwrap(), path)
}

/// A fresh path under the test target directory.
pub fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bma-approval");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!("{}-{name}", std::process::id()))
}

/// The JCS text of a statement written as JSON.
pub fn statement(value: &serde_json::Value) -> String {
    String::from_utf8(jcs(value).unwrap()).unwrap()
}
