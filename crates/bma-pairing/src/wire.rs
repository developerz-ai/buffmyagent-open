//! The enrolment wire (`105/04` flow): paths, the calls the helper sends and the answers it
//! reads. The app half (`apps/web/app/helpers/`) serves the same shapes.
//!
//! | # | Call | Path | Signed |
//! |---|---|---|---|
//! | 2 | `enrol-start` | `POST /v1/helpers/enrolments` | yes, by the identity key the body carries |
//! | 3 | `enrol-poll` | `POST /v1/helpers/enrolments/poll` | yes |
//! | 9 | `enrol-confirm` | `POST /v1/helpers/enrolments/confirm` | yes |
//! | 9 | `enrol-deny` | `POST /v1/helpers/enrolments/deny` | yes |
//! | 9 | `token-mint` | `POST /v1/helpers/tokens` | yes |

use bma_approval::GateSet;
use bma_approval::approvers::Signature;
use serde::{Deserialize, Serialize};

/// `enrol-start`.
pub const START_PATH: &str = "/v1/helpers/enrolments";
/// `enrol-poll`.
pub const POLL_PATH: &str = "/v1/helpers/enrolments/poll";
/// `enrol-confirm`.
pub const CONFIRM_PATH: &str = "/v1/helpers/enrolments/confirm";
/// `enrol-deny`.
pub const DENY_PATH: &str = "/v1/helpers/enrolments/deny";
/// `token-mint`.
pub const TOKEN_PATH: &str = "/v1/helpers/tokens";

/// One call to send: a `POST` with a JSON body and, when signed, its header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The path on the app origin.
    pub path: &'static str,
    /// The JSON body.
    pub body: Vec<u8>,
    /// `(X-BMA-Signature, value)` for a signed call.
    pub signature: Option<(&'static str, String)>,
}

/// What the helper says about itself at `enrol-start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Machine {
    /// `linux`, `macos`, `windows`.
    pub platform: String,
    /// `x86_64`, `aarch64`.
    pub arch: String,
    /// The helper's version.
    pub version: String,
    /// The name the person sees.
    pub name: String,
}

/// The answer to `enrol-start`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Started {
    /// The enrolment id, used in every later call.
    pub enrolment_id: String,
    /// 8 Crockford base32 characters.
    pub user_code: String,
    /// Where the person enters it.
    pub verification_uri: String,
    /// Seconds, 600.
    pub expires_in: u64,
    /// Seconds between polls, 5.
    pub interval: u64,
}

impl Started {
    /// The code as the person types it, `XXXX-XXXX`, or `None` for a code that is not 8 Crockford
    /// base32 characters.
    #[must_use]
    pub fn display_code(&self) -> Option<String> {
        let code = &self.user_code;
        let crockford =
            |c: char| c.is_ascii_digit() || (c.is_ascii_uppercase() && !"ILOU".contains(c));
        (code.len() == 8 && code.chars().all(crockford))
            .then(|| format!("{}-{}", &code[..4], &code[4..]))
    }
}

/// One approver key the server relayed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayedApprover {
    /// The passkey's credential id.
    pub device: String,
    /// The person.
    pub user: String,
    /// What they called it.
    pub name: String,
    /// SPKI DER, base64url. ES256 only.
    pub spki: String,
}

/// An approved enrolment, as `enrol-poll` answers it, the same every time until confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approved {
    /// The new helper row.
    pub helper_id: String,
    /// The org UUID.
    pub org: String,
    /// The org slug: the state directory is `enrolments/<org-slug>/`.
    pub org_slug: String,
    /// The approver keys to pin.
    pub approvers: Vec<RelayedApprover>,
    /// The approval: a passkey assertion over the pairing digest. Absent only for a
    /// `--code-file` enrolment, approved before the helper's keys existed.
    #[serde(default)]
    pub assertion: Option<Signature>,
    /// The default gate set.
    pub gates: GateSet,
    /// App origins a passkey assertion may name.
    pub origins: Vec<String>,
    /// The relying party id.
    pub rp_id: String,
}

/// `enrol-poll`'s answer. Denied and expired arrive as `X_HELPER_ENROLMENT_*` refusals.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Polled {
    /// Not approved yet: poll again after `interval`.
    Pending,
    /// Approved: check it.
    Approved(Box<Approved>),
}
