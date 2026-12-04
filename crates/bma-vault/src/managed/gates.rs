//! Signed gates (104/25 steps 14 to 16): the approver keys and gate classes a person sealed with
//! a secret, so the app cannot lower them, and the statement that changes them.
//!
//! In JCS `signed_gates` is `null` or `{"approver_keys_sha256":[…],"classes":[…]}`, each list
//! sorted by byte order without repeats. The change statement is the JCS of
//! `{"ctx":"bma.managed-gate-change.v1","exp":…,"nonce":…,"org":…,"secret":…,"signed_gates":…,"version":…}`,
//! `version` being the version it replaces and `exp` the Unix second from which it applies
//! nowhere. Its signature is checked with `bma-approval` by the sidecar, which also spends the
//! nonce, not here.

use bma_canon::Json;
use bma_types::Code;

use super::ManagedAddress;
use super::json::{
    canonical, integer, is_sha256_hex, is_sorted_set, members, number, object, parse, sorted_set,
    string, strings, text, texts,
};
use super::names::segment;
use crate::format::MAX_INTEGER;

/// The most approver keys or classes in one set.
pub const MAX_GATE_ENTRIES: usize = 16;

/// The context of a gate change statement.
pub const GATE_CHANGE_CTX: &str = "bma.managed-gate-change.v1";

/// The gates a person sealed: only these keys may approve, for these classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGates {
    approver_keys_sha256: Vec<String>,
    classes: Vec<String>,
}

fn is_class(class: &str) -> bool {
    (1..=64).contains(&class.len())
        && class.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

impl SignedGates {
    /// A set, sorted and without repeats.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` when either list is empty or longer than 16, a key hash is not 64
    /// lowercase hex characters, or a class is not `[a-z0-9_.-]{1,64}`.
    pub fn new(approver_keys_sha256: Vec<String>, classes: Vec<String>) -> Result<Self, Code> {
        let gates = Self {
            approver_keys_sha256: sorted_set(approver_keys_sha256),
            classes: sorted_set(classes),
        };
        gates
            .valid()
            .then_some(gates)
            .ok_or(Code::SecretValueInvalid)
    }

    fn valid(&self) -> bool {
        let sized = |list: &[String]| (1..=MAX_GATE_ENTRIES).contains(&list.len());
        sized(&self.approver_keys_sha256)
            && sized(&self.classes)
            && is_sorted_set(&self.approver_keys_sha256)
            && is_sorted_set(&self.classes)
            && self
                .approver_keys_sha256
                .iter()
                .all(|key| is_sha256_hex(key))
            && self.classes.iter().all(|class| is_class(class))
    }

    /// SHA-256 of each approver public key that may sign, lowercase hex, sorted.
    #[must_use]
    pub fn approver_keys_sha256(&self) -> &[String] {
        &self.approver_keys_sha256
    }

    /// The gate classes enforced, sorted.
    #[must_use]
    pub fn classes(&self) -> &[String] {
        &self.classes
    }

    pub(crate) fn to_json(gates: Option<&Self>) -> Json {
        gates.map_or(Json::Null, |gates| {
            object(vec![
                ("approver_keys_sha256", texts(&gates.approver_keys_sha256)),
                ("classes", texts(&gates.classes)),
            ])
        })
    }

    /// Reads `null` or a set in its one spelling: unsorted or repeated entries are refused.
    pub(crate) fn from_json(json: &Json) -> Option<Option<Self>> {
        if matches!(json, Json::Null) {
            return Some(None);
        }
        let m = members(json, &["approver_keys_sha256", "classes"])?;
        let gates = Self {
            approver_keys_sha256: strings(m[0])?,
            classes: strings(m[1])?,
        };
        gates.valid().then_some(Some(gates))
    }
}

/// The statement a key already in the set signs to change it (`POST /v1/vault/regate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateChange {
    /// The org, the secret and the version being replaced.
    pub address: ManagedAddress,
    /// The new set; `None` turns signed gates off.
    pub signed_gates: Option<SignedGates>,
    /// A single-use nonce, one object-name segment.
    pub nonce: String,
    /// Unix seconds: from this moment the statement changes nothing. The sidecar keeps the spent
    /// nonce until then, so a statement a person signed and then dropped cannot be applied later.
    pub exp: u64,
}

impl GateChange {
    /// The canonical bytes the approver signs.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1, an `exp` over 2^53 - 1 or a
    /// nonce that is not a segment.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        segment(&self.nonce)?;
        if self.exp > MAX_INTEGER {
            return Err(Code::SecretValueInvalid);
        }
        let tree = self.address.members(vec![
            ("ctx", text(GATE_CHANGE_CTX)),
            ("exp", integer(self.exp)),
            ("nonce", text(&self.nonce)),
            (
                "signed_gates",
                SignedGates::to_json(self.signed_gates.as_ref()),
            ),
        ])?;
        canonical(&tree, Code::SecretValueInvalid)
    }

    /// Reads a statement, strictly: only the one spelling [`Self::to_bytes`] writes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let tree = parse(bytes, refused)?;
        let m = members(
            &tree,
            &[
                "ctx",
                "nonce",
                "org",
                "secret",
                "signed_gates",
                "version",
                "exp",
            ],
        )
        .ok_or(refused)?;
        if string(m[0]).as_deref() != Some(GATE_CHANGE_CTX) {
            return Err(refused);
        }
        let change = Self {
            address: ManagedAddress::from_members(m[2], m[3], m[5]).ok_or(refused)?,
            signed_gates: SignedGates::from_json(m[4]).ok_or(refused)?,
            nonce: string(m[1]).ok_or(refused)?,
            exp: number(m[6], MAX_INTEGER).ok_or(refused)?,
        };
        (change.to_bytes().map_err(|_| refused)? == bytes)
            .then_some(change)
            .ok_or(refused)
    }
}
