//! [`Owner`]: the person this helper belongs to, fixed at enrolment and never read from a frame.
//!
//! `enrolment.json` (`bma_pairing::files::EnrolmentRecord`) does not record who enrolled. The
//! enrolment does pin that person's passkeys in `pins.json` with `added_by: "pair"`, and pairing
//! refuses an answer whose approver keys name more than one person (`bma_pairing::enrol`). Pins
//! are never deleted (a revoke keeps a tombstone), so the first pin added by `pair` names the
//! owner for the life of the enrolment.
//!
//! A `--code-file` enrolment pins nothing: its owner is [`Owner::Unknown`] until a person pairs
//! at the machine. See [`crate::admit`] for what that allows.
//!
//! The file is read without its MAC: whoever can write `pins.json` can write `grants.json` too,
//! and local access is trusted by contract. A file that does not read is [`Owner::Unknown`].

use std::path::Path;

use serde::Deserialize;

use crate::store::read_bounded;

/// The pins file inside the enrolment's directory (`bma-approval`'s name).
pub const PINS_FILE: &str = "pins.json";

const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
struct Pins {
    pins: Vec<Pin>,
}

#[derive(Deserialize)]
struct Pin {
    user: String,
    added_by: String,
}

/// Who owns this helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The person (their user UUID, as the app names them in `actor.person`).
    Known(String),
    /// No pairing pin: nobody can be told apart from a teammate yet.
    Unknown,
}

impl Owner {
    /// The owner recorded in `enrolment_dir`'s pins.
    #[must_use]
    pub fn load(enrolment_dir: &Path) -> Self {
        let Ok(Some(bytes)) = read_bounded(&enrolment_dir.join(PINS_FILE), MAX_BYTES) else {
            return Self::Unknown;
        };
        // `bma-sealed v1 <mac>` on the first line, then the JSON body.
        let body = match bytes.iter().position(|b| *b == b'\n') {
            Some(at) if bytes.starts_with(b"bma-sealed ") => &bytes[at + 1..],
            _ => &bytes[..],
        };
        serde_json::from_slice::<Pins>(body)
            .ok()
            .and_then(|pins| {
                pins.pins
                    .into_iter()
                    .find(|pin| pin.added_by == "pair" && !pin.user.is_empty())
            })
            .map_or(Self::Unknown, |pin| Self::Known(pin.user))
    }

    /// True when `person` is the owner.
    #[must_use]
    pub fn is(&self, person: Option<&str>) -> bool {
        matches!((self, person), (Self::Known(owner), Some(person)) if owner == person)
    }
}
