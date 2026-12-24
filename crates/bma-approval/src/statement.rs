//! Signed statements this crate verifies but does not define: `bma.task-scope.v1` and
//! `bma.gate-change.v1` are `106/01`'s bytes. Every statement follows `108/01`: a JCS object with
//! `t`, `org`, `iat`, `exp`, `nonce`, unknown members refused, verified over the exact text it
//! arrived as. A canonical request has no `t`, so neither can stand in for the other.

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::encoding::{b64u_decode, is_canonical};
use crate::reason::Reason;

/// `bma.task-scope.v1`: one approver releases up to `maxUses` requests inside a scope.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskScope {
    /// Always `bma.task-scope.v1`.
    pub t: String,
    /// Org UUID.
    pub org: String,
    /// Issued, Unix seconds.
    pub iat: u64,
    /// Expires, Unix seconds. At most 28,800 after `iat`.
    pub exp: u64,
    /// 16 random bytes, base64url: the statement's use counter is keyed by it.
    pub nonce: String,
    /// Project UUID.
    pub project: String,
    /// Connection UUID.
    pub connection: String,
    /// The run it covers, or …
    #[serde(default)]
    pub run: Option<String>,
    /// … the client it covers.
    #[serde(default)]
    pub client: Option<String>,
    /// Gate class.
    pub class: String,
    /// Methods it covers.
    pub methods: Vec<String>,
    /// The one host it covers.
    pub host: String,
    /// 1 to 500.
    #[serde(rename = "maxUses")]
    pub max_uses: u32,
    /// The rule id it was asked for.
    pub rule: String,
}

/// `bma.gate-change.v1`: a person with `policy:lower` replaces the gate set.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateChange {
    /// Always `bma.gate-change.v1`.
    pub t: String,
    /// Org UUID.
    pub org: String,
    /// Issued, Unix seconds.
    pub iat: u64,
    /// Expires, at most 600 after `iat`.
    pub exp: u64,
    /// 16 random bytes, base64url.
    pub nonce: String,
    /// Helper ids it applies to. This helper must be listed.
    pub helpers: Vec<String>,
    /// The new `rev`.
    pub rev: u64,
    /// SHA-256 of the JCS of the set it replaces.
    pub before_sha256: String,
    /// SHA-256 of the JCS of the replacement.
    pub after_sha256: String,
    /// SHA-256 of the change set (106's record), display only here.
    pub change_sha256: String,
    /// Display only.
    pub summary: String,
}

/// Statement kinds with their `t` and longest life.
pub trait Statement: DeserializeOwned {
    /// The `t` member.
    const T: &'static str;
    /// `exp - iat` at most.
    const MAX_LIFE: u64;
    /// The common members.
    fn header(&self) -> (&str, &str, u64, u64, &str);
    /// The kind's own rules between its members.
    fn well_formed(&self) -> bool {
        true
    }
}

impl Statement for TaskScope {
    const T: &'static str = "bma.task-scope.v1";
    const MAX_LIFE: u64 = 28_800;
    fn header(&self) -> (&str, &str, u64, u64, &str) {
        (&self.t, &self.org, self.iat, self.exp, &self.nonce)
    }
    /// One of a run and a client, and 1 to 500 uses.
    fn well_formed(&self) -> bool {
        self.run.is_some() != self.client.is_some() && (1..=500).contains(&self.max_uses)
    }
}

impl Statement for GateChange {
    const T: &'static str = "bma.gate-change.v1";
    const MAX_LIFE: u64 = 600;
    fn header(&self) -> (&str, &str, u64, u64, &str) {
        (&self.t, &self.org, self.iat, self.exp, &self.nonce)
    }
}

/// Reads a statement from the text it was signed as. Shape only: signatures and `exp` against
/// the clock are the caller's next steps.
///
/// # Errors
///
/// [`Reason::BadSignature`] for text that is not its own JCS form, an unknown or missing member,
/// another `t`, `exp` not after `iat`, a life over the kind's limit, a nonce that is not 16
/// bytes, or members that break the kind's own rules ([`Statement::well_formed`]).
pub fn parse<S: Statement>(text: &str) -> Result<S, Reason> {
    if !is_canonical(text) {
        return Err(Reason::BadSignature);
    }
    let statement: S = serde_json::from_str(text).map_err(|_| Reason::BadSignature)?;
    let (t, org, iat, exp, nonce) = statement.header();
    let nonce_ok = b64u_decode(nonce).is_some_and(|bytes| bytes.len() == 16);
    let life_ok = exp > iat && exp - iat <= S::MAX_LIFE;
    if t != S::T || org.is_empty() || !life_ok || !nonce_ok || !statement.well_formed() {
        return Err(Reason::BadSignature);
    }
    Ok(statement)
}
