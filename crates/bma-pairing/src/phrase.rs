//! The pairing digest and its four words (`105/04` steps 1 and 2). The browser computes the same
//! words from the keys the server relayed; a person compares them once. A control plane that swaps
//! the helper's vault key or adds an approver key during pairing changes the digest, so the words
//! differ. `packages/domain/vectors/pairing-v1.json` is the contract, run by `tests/phrase_vectors.rs`.

use bma_approval::encoding::{jcs, sha256, sha256_hex};
use serde::Serialize;

/// The 1024 words, sorted, sixteen to a line. Each starts with a distinct four letters.
pub const WORDLIST: &str = include_str!("wordlist.txt");

/// The domain tag of the digest.
pub const CONTEXT: &str = "bma-helper/v1/pair";

/// What one pairing binds. Every hash is 64 lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PairingInput {
    /// The enrolment id the server gave.
    pub enrolment_id: String,
    /// The org UUID.
    pub org: String,
    /// SHA-256 of the helper's identity key, SPKI DER.
    pub identity_public_sha256: String,
    /// SHA-256 of the helper's vault key, X9.63 uncompressed.
    pub vault_public_sha256: String,
    /// [`approver_keys_sha256`] of the approver keys to be pinned.
    pub approver_keys_sha256: String,
    /// SHA-256 of the JCS of the gate set to be stored.
    pub gate_set_sha256: String,
    /// The app origin the helper was pointed at.
    pub origin: String,
}

#[derive(Serialize)]
struct Digested<'a> {
    ctx: &'static str,
    #[serde(flatten)]
    input: &'a PairingInput,
}

/// SHA-256 of the JCS of the sorted list of approver key hashes (each the SHA-256 hex of a key's
/// SPKI DER).
#[must_use]
pub fn approver_keys_sha256(key_hashes: &[String]) -> String {
    let mut sorted = key_hashes.to_vec();
    sorted.sort();
    jcs(&sorted)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default()
}

/// The JCS of `{ ctx, ...input }`: the bytes the digest is taken over.
#[must_use]
pub fn digested_bytes(input: &PairingInput) -> Vec<u8> {
    let value = Digested {
        ctx: CONTEXT,
        input,
    };
    jcs(&value).unwrap_or_default()
}

/// The pairing digest: SHA-256 of [`digested_bytes`].
#[must_use]
pub fn digest(input: &PairingInput) -> [u8; 32] {
    sha256(&digested_bytes(input))
}

/// The four words of a digest: its first 40 bits, as four 10-bit indexes into [`WORDLIST`].
#[must_use]
pub fn phrase(digest: &[u8; 32]) -> [&'static str; 4] {
    let words: Vec<&'static str> = WORDLIST.split_whitespace().collect();
    let bits = digest[..5]
        .iter()
        .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let word = |index: u32| {
        let at = usize::try_from((bits >> (30 - 10 * index)) & 0x3ff).unwrap_or(0);
        words.get(at).copied().unwrap_or("")
    };
    [word(0), word(1), word(2), word(3)]
}
