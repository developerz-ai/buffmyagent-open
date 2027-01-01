//! Why a check or an update did not happen, in a sentence for the person and a code.

use std::io;

use bma_types::Code;

use crate::verify::Refused;

/// Why there is no update.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// Built from source, or before there was a release key.
    #[error(
        "this build carries no release key, so it takes no update: only a signed release updates itself"
    )]
    NoKey,
    /// The release has no program for this system.
    #[error("the release has no program for this system")]
    NoTarget,
    /// The program's folder belongs to somebody else.
    #[error("{0} cannot be written by this user: update the helper the way it was installed")]
    NotOurs(String),
    /// A package manager's.
    #[error("a package installed this helper, and the package updates it")]
    Packaged,
    /// Not fetched.
    #[error("the release could not be fetched")]
    Fetch(Code),
    /// Fetched, and not taken.
    #[error("{0}")]
    Refused(#[from] Refused),
    /// The program is not what it should be, or does not run here.
    #[error("the new version was not installed: {0}")]
    Unfit(&'static str),
    /// Another update is under way.
    #[error("another update is under way")]
    Busy,
    /// The disk refused.
    #[error("a file could not be read or written: {0}")]
    Disk(#[from] io::Error),
}

impl UpdateError {
    /// The code beside the sentence.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Fetch(code) => *code,
            Self::Refused(
                Refused::KeysSignature | Refused::KeyExpired | Refused::ManifestSignature,
            ) => Code::HelperKeyNotPinned,
            Self::Busy => Code::HelperBusy,
            _ => Code::HelperUnsupported,
        }
    }
}
