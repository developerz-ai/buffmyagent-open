//! The enrolment client (`105/04` flow), sans I/O: it builds each call ([`crate::wire`] holds the
//! shapes) and reads each answer; the daemon sends them through the broker. Nothing is pinned until
//! [`Enrolment::check`] passed and the person said the words match.

use bma_approval::approvers::{Format, count};
use bma_approval::change::keeps_rules;
use bma_approval::encoding::{b64u, b64u_decode, hex, sha256_hex};
use bma_approval::sig::{is_p256_spki, key_id};
use bma_approval::{GateSet, Pins, Refusal, Tier};
use bma_types::Code;
use serde_json::json;

use crate::answer::is_org_slug;
use crate::phrase::{PairingInput, approver_keys_sha256, digest, digested_bytes, phrase};
use crate::signed::{HEADER, IdentityKey, header};
pub use crate::wire::{
    Approved, CONFIRM_PATH, Call, DENY_PATH, Machine, POLL_PATH, Polled, RelayedApprover,
    START_PATH, Started, TOKEN_PATH,
};

/// The highest `rev` of the gate set an enrolment starts from. A set at the end of the counter
/// could never change again, not even by a signed change; this leaves room for any real history.
pub const MAX_ENROLMENT_REV: u64 = 1 << 32;

/// What passed [`Enrolment::check`]: the words to show, and what will be written on yes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The four words.
    pub phrase: [&'static str; 4],
    /// The pairing digest, hex.
    pub digest: String,
    /// The pins to write.
    pub pins: Pins,
    /// The gate set to write.
    pub gates: GateSet,
    /// The approved answer it came from.
    pub approved: Approved,
    /// A person compared the words. `false` after `--code-file` until the UI's confirm arrives:
    /// the daemon keeps vault sharing off until then (step 9).
    pub phrase_confirmed: bool,
}

pub(crate) fn invalid() -> Refusal {
    Refusal::code(Code::HelperEnrolmentInvalid)
}

/// One enrolment in progress.
#[derive(Debug)]
pub struct Enrolment<'a> {
    /// The identity key.
    pub key: &'a IdentityKey,
    /// The vault key, X9.63 uncompressed.
    pub vault_public: &'a [u8],
    /// The app origin the helper was pointed at.
    pub origin: &'a str,
    /// From [`Started`].
    pub enrolment_id: &'a str,
}

/// `enrol-start`, signed by the identity key it carries, so the server knows the helper holds that
/// key from the first call (flow step 2). `code` is the pre-approved,
/// single-use code of `buffmyagent enroll --code-file` (step 9): the server then approves at once,
/// and the phrase is compared in the UI after the helper connects, with vault sharing off until a
/// person confirms it.
#[must_use]
pub fn start(
    key: &IdentityKey,
    vault_public: &[u8],
    machine: &Machine,
    code: Option<&str>,
    ts: u64,
    nonce16: &[u8; 16],
) -> Call {
    let mut body = json!({
        "identity_public": b64u(&key.spki()),
        "vault_public": b64u(vault_public),
        "platform": machine.platform, "arch": machine.arch,
        "version": machine.version, "name": machine.name,
    });
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    signed(key, START_PATH, &body, ts, nonce16)
}

/// `token-mint` for an enrolled helper.
#[must_use]
pub fn token_mint(key: &IdentityKey, helper_id: &str, ts: u64, nonce16: &[u8; 16]) -> Call {
    signed(
        key,
        TOKEN_PATH,
        &json!({ "helper_id": helper_id }),
        ts,
        nonce16,
    )
}

fn signed(
    key: &IdentityKey,
    path: &'static str,
    body: &serde_json::Value,
    ts: u64,
    nonce16: &[u8; 16],
) -> Call {
    let body = body.to_string().into_bytes();
    let value = header(key, "POST", path, &body, ts, nonce16);
    Call {
        path,
        body,
        signature: Some((HEADER, value)),
    }
}

impl Enrolment<'_> {
    /// `enrol-poll`.
    #[must_use]
    pub fn poll(&self, ts: u64, nonce16: &[u8; 16]) -> Call {
        signed(
            self.key,
            POLL_PATH,
            &json!({ "enrolment_id": self.enrolment_id }),
            ts,
            nonce16,
        )
    }

    /// `enrol-confirm`, after the words matched and the first token was minted.
    #[must_use]
    pub fn confirm(&self, ts: u64, nonce16: &[u8; 16]) -> Call {
        signed(
            self.key,
            CONFIRM_PATH,
            &json!({ "enrolment_id": self.enrolment_id }),
            ts,
            nonce16,
        )
    }

    /// `enrol-deny`, on no or a timeout, after deleting the keys' copies.
    #[must_use]
    pub fn deny(&self, ts: u64, nonce16: &[u8; 16]) -> Call {
        signed(
            self.key,
            DENY_PATH,
            &json!({ "enrolment_id": self.enrolment_id }),
            ts,
            nonce16,
        )
    }

    /// The pairing input from this helper's own keys and what the server relayed.
    fn input(&self, approved: &Approved) -> Option<PairingInput> {
        let mut hashes = Vec::new();
        for approver in &approved.approvers {
            let spki = b64u_decode(&approver.spki).filter(|spki| is_p256_spki(spki))?;
            hashes.push(key_id(&spki));
        }
        Some(PairingInput {
            enrolment_id: self.enrolment_id.to_owned(),
            org: approved.org.clone(),
            identity_public_sha256: self.key.id(),
            vault_public_sha256: sha256_hex(self.vault_public),
            approver_keys_sha256: approver_keys_sha256(&hashes),
            gate_set_sha256: approved.gates.sha256(),
            origin: self.origin.to_owned(),
        })
    }

    /// What every answer must hold: ES256 keys of one person, an origin the helper was pointed at,
    /// a slug the state directory may be named after, and a gate set that keeps every built-in
    /// rule (a strict `consent_from_cloud` only tightens, so it is accepted) with room left to
    /// change ([`MAX_ENROLMENT_REV`]).
    fn shape_ok(&self, approved: &Approved, person: &str) -> bool {
        let gates_ok = approved.gates.validate().is_ok()
            && approved.gates.rev <= MAX_ENROLMENT_REV
            && keeps_rules(&GateSet::builtin(), &approved.gates);
        let origin_ok = approved.origins.iter().any(|origin| origin == self.origin);
        // Every approver key is the approving person's own: the words cover the keys, not who
        // holds them, so a key the cloud labelled as someone else's is refused.
        let one_person = approved
            .approvers
            .iter()
            .all(|approver| approver.user == person);
        !approved.approvers.is_empty()
            && gates_ok
            && origin_ok
            && one_person
            && is_org_slug(&approved.org_slug)
    }

    /// A `--code-file` enrolment: the code was approved before this helper's keys existed, so no
    /// assertion can cover them. Nothing is pinned: gated calls refuse (`no_approver`) until a
    /// phone is paired (`108/08`) or a person pairs at the machine; ungated calls run. The words are
    /// returned for the app to show, `phrase_confirmed` stays false.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` for an answer of the wrong shape.
    pub fn check_preapproved(&self, approved: &Approved) -> Result<Checked, Refusal> {
        let person = approved
            .approvers
            .first()
            .map(|first| first.user.clone())
            .unwrap_or_default();
        if !self.shape_ok(approved, &person) {
            return Err(invalid());
        }
        let input = self.input(approved).ok_or_else(invalid)?;
        let digest = digest(&input);
        Ok(Checked {
            phrase: phrase(&digest),
            digest: hex(&digest),
            pins: Pins {
                pins: Vec::new(),
                origins: vec![self.origin.to_owned()],
                rp_id: approved.rp_id.clone(),
            },
            gates: approved.gates.clone(),
            approved: approved.clone(),
            phrase_confirmed: false,
        })
    }

    /// Checks an approved answer before anything is shown or pinned: the shape above, and a
    /// passkey assertion by one of the relayed keys over the digest this helper computes from its
    /// own keys.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` for any check that fails.
    pub fn check(&self, approved: &Approved) -> Result<Checked, Refusal> {
        let assertion = approved.assertion.as_ref().ok_or_else(invalid)?;
        if assertion.fmt != Format::Webauthn || !self.shape_ok(approved, &assertion.user) {
            return Err(invalid());
        }
        let input = self.input(approved).ok_or_else(invalid)?;
        // Only the origin the helper was pointed at is pinned: it is the one the words cover.
        let mut pins = Pins {
            pins: Vec::new(),
            origins: vec![self.origin.to_owned()],
            rp_id: approved.rp_id.clone(),
        };
        for approver in &approved.approvers {
            pins.pin_enrolment_passkey(
                &approver.device,
                &approver.user,
                &approver.name,
                &approver.spki,
            )
            .map_err(|_| invalid())?;
        }
        // The step-up digest is the hex of the pairing digest: the passkey signed the challenge
        // derived from those 64 characters, as `count` derives it from the digested bytes.
        let digested = digested_bytes(&input);
        count(
            &pins,
            std::slice::from_ref(assertion),
            &digested,
            Tier::High,
            1,
        )
        .map_err(|_| invalid())?;
        let digest = digest(&input);
        Ok(Checked {
            phrase: phrase(&digest),
            digest: hex(&digest),
            pins,
            gates: approved.gates.clone(),
            approved: approved.clone(),
            phrase_confirmed: false,
        })
    }
}
