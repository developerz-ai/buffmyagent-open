//! One enrolment's trust files, opened under its MAC key: `enrolment.json`, `pins.json`,
//! `gates.json` (`bma-approval`), `consumed.redb`, and `writers.json`, the vault writers whose
//! item versions this helper accepts.
//!
//! `writers.json` is sealed and anchored in `consumed.redb` like the pin and gate files, so a
//! deleted file, a changed byte or an older copy put back reads as tampered, and a tampered or
//! missing file trusts no writer: every private item then fails to decrypt (fail closed).
//!
//! Honest limit: no slice writes `writers.json` from a pairing yet. Enrolment (`105/04`) pins
//! approver keys and gates, not the vault writers' signing keys, so on a freshly enrolled helper
//! every private-vault item answers `X_SECRET_DECRYPT_FAILED` until the writer pinning lands
//! (`104/15`'s sharing flow) and calls [`Trust::save_writers`].

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::Gate;
use bma_approval::consumed::Consumed;
use bma_approval::encoding::sha256_hex;
use bma_approval::sealed::{self, MacKey, Opened};
use bma_approval::store::TrustDir;
use bma_pairing::files::{self as pairing_files, EnrolmentRecord};
use bma_types::{Code, ItemId};
use bma_vault::TrustedSigners;
use bma_vault::hpke::{PublicKeyBytes, check_public_key};
use serde::{Deserialize, Serialize};

/// The writers file's name.
pub const WRITERS: &str = "writers.json";

/// `writers.json`: signing keys (X9.63, base64url) this helper accepts as item writers, and keys
/// it revoked for good.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writers {
    /// Trusted writers.
    pub trusted: Vec<String>,
    /// Revoked writers: never trusted again.
    #[serde(default)]
    pub revoked: Vec<String>,
}

/// The trust files of one enrolment.
pub struct Trust {
    dir: TrustDir,
    key: MacKey,
    ledger: Consumed,
}

impl std::fmt::Debug for Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Trust(..)")
    }
}

/// `local.json` and `grants.json` are sealed with this enrolment's key and anchored in its ledger
/// (`bma_egress::seal`): the daemon registers its trust files when it opens the enrolment.
impl bma_egress::seal::Seal for Trust {
    fn key(&self) -> &MacKey {
        &self.key
    }
    fn ledger(&self) -> &Consumed {
        &self.ledger
    }
}

impl Trust {
    /// Opens `enrolment_dir` under `key`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` when the ledger cannot be opened.
    pub fn open(enrolment_dir: &Path, key: MacKey) -> Result<Self, Code> {
        let dir = TrustDir::new(enrolment_dir);
        let ledger = dir.consumed().map_err(|_| Code::HelperEnrolmentInvalid)?;
        Ok(Self { dir, key, ledger })
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &TrustDir {
        &self.dir
    }

    /// The MAC key.
    #[must_use]
    pub fn key(&self) -> &MacKey {
        &self.key
    }

    /// The single-use ledger.
    #[must_use]
    pub fn ledger(&self) -> &Consumed {
        &self.ledger
    }

    /// Refuses a version of `item` below the highest one opened on this helper: which version is
    /// current is the app's word, and an app that names an older one gets nothing opened. Called
    /// once the version's writer is authenticated, so nobody else moves the record.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VERSION_CONFLICT` for an older version; `X_HELPER_BUSY` when the ledger cannot
    /// say.
    pub fn admit_version(&self, item: ItemId, version: u64) -> Result<(), Code> {
        let highest = self
            .ledger
            .highest_seen(&item.to_string(), version)
            .map_err(|_| Code::HelperBusy)?;
        if version < highest {
            tracing::warn!("a sealed item came back at an older version than one opened here");
            return Err(Code::SecretVersionConflict);
        }
        Ok(())
    }

    /// Drops ledger records past their `until`. Run at open and with every `status`.
    pub fn purge(&self, now: u64) {
        if self.ledger.purge(now).is_err() {
            tracing::warn!("consumed.redb could not be purged");
        }
    }

    /// `enrolment.json`, verified.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` when it is missing, changed, or unreadable.
    pub fn record(&self) -> Result<EnrolmentRecord, Code> {
        match pairing_files::read(&self.dir, &self.key) {
            Ok(Opened::Ok(record)) => Ok(record),
            _ => Err(Code::HelperEnrolmentInvalid),
        }
    }

    /// The pins and gates as they are on disk now. A file that cannot be read is tampered: every
    /// gated call then needs a proof no one can give (`bma-approval`'s rule).
    #[must_use]
    pub fn gate(&self) -> Gate {
        self.dir
            .gate(&self.key, &self.ledger)
            .unwrap_or_else(|_| Gate::new(Opened::Tampered, Opened::Tampered))
    }

    /// The writers this helper trusts now. Missing or tampered: none.
    #[must_use]
    pub fn writers(&self) -> TrustedSigners {
        let mut signers = TrustedSigners::new();
        let Some(writers) = self.load_writers() else {
            return signers;
        };
        for key in writers.revoked.iter().filter_map(|key| public(key)) {
            signers.revoke(key);
        }
        for key in writers.trusted.iter().filter_map(|key| public(key)) {
            signers.trust(key);
        }
        signers
    }

    fn load_writers(&self) -> Option<Writers> {
        let file = sealed::read_bytes(&self.dir.path().join(WRITERS)).ok()??;
        let anchor = self.ledger.anchor(WRITERS).ok()??;
        if sha256_hex(&file) != anchor {
            tracing::warn!("writers.json does not match its anchor: trusting no writer");
            return None;
        }
        match sealed::parse::<Writers>(&self.key, &file) {
            Opened::Ok(writers) => Some(writers),
            _ => None,
        }
    }

    /// Writes `writers.json` and anchors it. A key in `revoked` of the stored file stays revoked.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` when a key is not a P-256 point or the disk refused.
    pub fn save_writers(&self, writers: &Writers) -> Result<(), Code> {
        let mut next = writers.clone();
        if let Some(stored) = self.load_writers() {
            for key in stored.revoked {
                if !next.revoked.contains(&key) {
                    next.revoked.push(key);
                }
            }
        }
        next.trusted.retain(|key| !next.revoked.contains(key));
        if next.trusted.iter().any(|key| public(key).is_none()) {
            return Err(Code::HelperEnrolmentInvalid);
        }
        let path = self.dir.path().join(WRITERS);
        let sha =
            sealed::write(&self.key, &path, &next).map_err(|_| Code::HelperEnrolmentInvalid)?;
        self.ledger
            .set_anchor(WRITERS, &sha)
            .map_err(|_| Code::HelperEnrolmentInvalid)
    }
}

/// A writer key from its base64url text: 65 bytes, a point on the curve.
fn public(text: &str) -> Option<PublicKeyBytes> {
    let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()?;
    check_public_key(&bytes).ok()
}

/// The base64url text of a writer key, for [`Writers`].
#[must_use]
pub fn writer_text(key: &PublicKeyBytes) -> String {
    URL_SAFE_NO_PAD.encode(key)
}
