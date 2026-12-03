//! [`Owner`]: the person this helper belongs to, fixed at enrolment and never read from a frame.
//!
//! | Source, in order | Read as |
//! |---|---|
//! | `enrolment.json`'s `owner` (`bma_pairing::files::EnrolmentRecord`) | the person whose passkey approved the enrolment |
//! | else `pins.json`: the first pin added by `pair` that is not revoked | a record written before `owner` was kept |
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
//! Both files are read without their MAC: whoever can write them can write `grants.json` too, and
//! local access is trusted by contract. A file that does not read is skipped.

use std::path::Path;

use serde::Deserialize;

use crate::store::read_bounded;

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

/// The JSON body of a sealed file (`bma-sealed v1 <mac>` on the first line), unverified.
fn body(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|b| *b == b'\n') {
        Some(at) if bytes.starts_with(b"bma-sealed ") => &bytes[at + 1..],
        _ => bytes,
    }
}

fn read(enrolment_dir: &Path, name: &str) -> Option<Vec<u8>> {
    read_bounded(&enrolment_dir.join(name), MAX_BYTES)
        .ok()
        .flatten()
}

fn recorded(enrolment_dir: &Path) -> Option<String> {
    let bytes = read(enrolment_dir, ENROLMENT_FILE)?;
    serde_json::from_slice::<Record>(body(&bytes))
        .ok()?
        .owner
        .filter(|owner| !owner.is_empty())
}

fn first_active_pair_pin(enrolment_dir: &Path) -> Option<String> {
    let bytes = read(enrolment_dir, PINS_FILE)?;
    serde_json::from_slice::<Pins>(body(&bytes))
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
        recorded(enrolment_dir)
            .or_else(|| first_active_pair_pin(enrolment_dir))
            .map_or(Self::Unknown, Self::Known)
    }

    /// True when `person` is the owner.
    #[must_use]
    pub fn is(&self, person: Option<&str>) -> bool {
        matches!((self, person), (Self::Known(owner), Some(person)) if owner == person)
    }
}
