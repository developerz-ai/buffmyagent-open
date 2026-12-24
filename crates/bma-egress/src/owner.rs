//! [`Owner`]: the person this helper belongs to, fixed at enrolment and never read from a frame.
//!
//! | Source, in order | Read as |
//! |---|---|
//! | `enrolment.json`'s `owner` (`bma_pairing::files::EnrolmentRecord`) | the person whose passkey approved the enrolment |
//! | no owner there: `pins.json`'s first pin added by `pair` that is not revoked | a record written before `owner` was kept |
//! | else | [`Owner::Unknown`] |
//!
//! The pin rule is only a fallback: pairing again keeps the old pins as revoked tombstones and
//! drops the old active ones, so the first active `pair` pin is the last enrolment's person; but
//! a phone paired by QR later is a `pair` pin too, and once the enrolment's own pin is revoked
//! it would come first. The recorded owner has no such gap.
//!
//! A `--code-file` enrolment pins and records nobody: its owner is [`Owner::Unknown`] until a
//! person pairs at the machine. See [`crate::admit`] for what that allows.
//!
//! Both files are believed as `local.json` and `grants.json` are ([`crate::seal`]): the MAC of the
//! enrolment's key, and for `pins.json` its anchor (`enrolment.json` is written once, by the
//! pairing that made the key, and has none). A record that was changed names nobody: the pins are
//! not asked instead.

use std::path::Path;

use serde::Deserialize;

use crate::seal::{self, Read};

/// The pins file inside the enrolment's directory (`bma-approval`'s name).
pub const PINS_FILE: &str = "pins.json";

/// The enrolment record inside the enrolment's directory (`bma-pairing`'s name).
pub(crate) const ENROLMENT_FILE: &str = "enrolment.json";

const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
struct Pins {
    pins: Vec<Pin>,
}

#[derive(Deserialize)]
struct Pin {
    user: String,
    added_by: String,
    #[serde(default)]
    revoked_at: Option<u64>,
}

/// The one field of `enrolment.json` read here; the rest is `bma-pairing`'s.
#[derive(Deserialize)]
struct Record {
    #[serde(default)]
    owner: Option<String>,
}

/// The recorded owner, `Ok(None)` when no record names one, `Err` when the record is not to be
/// believed.
fn recorded(enrolment_dir: &Path) -> Result<Option<String>, ()> {
    match seal::read_unanchored(enrolment_dir, ENROLMENT_FILE, MAX_BYTES) {
        Read::Missing => Ok(None),
        Read::Body(body) => {
            let record = serde_json::from_slice::<Record>(&body).map_err(|_| ())?;
            Ok(record.owner.filter(|owner| !owner.is_empty()))
        }
        Read::Tampered => Err(()),
    }
}

fn first_active_pair_pin(enrolment_dir: &Path) -> Option<String> {
    let Read::Body(body) = seal::read(enrolment_dir, PINS_FILE, MAX_BYTES) else {
        return None;
    };
    serde_json::from_slice::<Pins>(&body)
        .ok()?
        .pins
        .into_iter()
        .find(|pin| pin.added_by == "pair" && pin.revoked_at.is_none() && !pin.user.is_empty())
        .map(|pin| pin.user)
}

/// Who owns this helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The person (their user UUID, as the app names them in `actor.person`).
    Known(String),
    /// Nobody recorded: nobody can be told apart from a teammate yet.
    Unknown,
}

impl Owner {
    /// The owner of the enrolment in `enrolment_dir`: see the module table.
    #[must_use]
    pub fn load(enrolment_dir: &Path) -> Self {
        match recorded(enrolment_dir) {
            Ok(Some(owner)) => Self::Known(owner),
            Ok(None) => first_active_pair_pin(enrolment_dir).map_or(Self::Unknown, Self::Known),
            Err(()) => Self::Unknown,
        }
    }

    /// True when `person` is the owner.
    #[must_use]
    pub fn is(&self, person: Option<&str>) -> bool {
        matches!((self, person), (Self::Known(owner), Some(person)) if owner == person)
    }
}
