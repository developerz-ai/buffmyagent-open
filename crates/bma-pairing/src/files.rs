//! What a confirmed enrolment writes into its state directory (`enrolments/<org-slug>/`):
//! `enrolment.json` (who it is, nothing secret) and, through `bma-approval`, `pins.json` and
//! `gates.json`. All three are sealed under the MAC key and written by atomic rename; the trust
//! files are also anchored in the ledger. Keys stay in the OS keystore.

use std::io;

use bma_approval::consumed::Consumed;
use bma_approval::sealed::{self, MacKey, Opened, WriteError};
use bma_approval::store::TrustDir;
use serde::{Deserialize, Serialize};

use crate::enrol::Checked;

/// `enrolment.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentRecord {
    /// The helper row.
    pub helper_id: String,
    /// The org UUID.
    pub org: String,
    /// The org slug.
    pub org_slug: String,
    /// The enrolment it came from.
    pub enrolment_id: String,
    /// The app origin.
    pub origin: String,
    /// SHA-256 of the identity key's SPKI.
    pub identity_key: String,
    /// The pairing digest, hex: `buffmyagent fingerprint` prints its words again.
    pub pairing_digest: String,
    /// A person compared the words (see [`Checked::phrase_confirmed`]).
    pub phrase_confirmed: bool,
    /// The person who approved the enrolment (their user UUID): the helper's owner
    /// (`bma-egress`). Absent for a `--code-file` enrolment, which pins nobody, and in a record
    /// written before it was kept: those files still read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl EnrolmentRecord {
    /// The owner of a checked answer: the one person its pins name (pairing refuses an answer
    /// whose keys name more than one), or `None` when it pins nobody.
    #[must_use]
    pub fn owner_of(checked: &Checked) -> Option<String> {
        checked.pins.pins.first().map(|pin| pin.user.clone())
    }
}

const RECORD: &str = "enrolment.json";

/// Writes the three files of a checked, accepted enrolment.
///
/// # Errors
///
/// The disk or the ledger refused.
pub fn write(
    dir: &TrustDir,
    key: &MacKey,
    ledger: &Consumed,
    checked: &Checked,
    record: &EnrolmentRecord,
) -> Result<(), WriteError> {
    // Tombstones are kept forever: pairing again keeps every revoked pin of the old store, and a
    // key revoked here cannot come back through a new pairing.
    let mut pins = checked.pins.clone();
    if let Opened::Ok(old) = dir.load_pins(key, ledger)? {
        pins.pins = old
            .pins
            .into_iter()
            .filter(|pin| pin.revoked_at.is_some())
            .collect();
        for pin in checked.pins.pins.iter().cloned() {
            pins.add(pin).map_err(|_| WriteError::Revoked)?;
        }
    }
    dir.save_pins(key, ledger, &pins)?;
    dir.save_gates(key, ledger, &checked.gates)?;
    sealed::write(key, &dir.path().join(RECORD), record)?;
    Ok(())
}

/// Reads `enrolment.json`, verified.
///
/// # Errors
///
/// The disk refused.
pub fn read(dir: &TrustDir, key: &MacKey) -> io::Result<Opened<EnrolmentRecord>> {
    sealed::read(key, &dir.path().join(RECORD))
}

/// `buffmyagent fingerprint`: the four words again, from the recorded digest, and the vault key's
/// fingerprint (SHA-256 hex of its X9.63 bytes) that the secrets UI asks a person to compare.
#[must_use]
pub fn fingerprint(
    record: &EnrolmentRecord,
    vault_public: &[u8],
) -> Option<([&'static str; 4], String)> {
    let hex = record.pairing_digest.as_bytes();
    let lower_hex = |byte: &u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte);
    if hex.len() != 64 || !hex.iter().all(lower_hex) {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&hex[index * 2..index * 2 + 2]).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some((
        crate::phrase::phrase(&digest),
        bma_approval::encoding::sha256_hex(vault_public),
    ))
}
