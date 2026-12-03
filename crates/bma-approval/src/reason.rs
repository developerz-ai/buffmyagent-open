//! Why an approval was not enough. Every refusal of a gated call is `X_HELPER_APPROVAL_REFUSED`
//! with one of these in `meta.reason`; the app maps [`Reason::Missing`] to 106's pending answer.

use std::fmt;

use bma_types::Code;

/// The `meta.reason` of an `X_HELPER_APPROVAL_REFUSED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A rule matched and no proof came with the call, or the proof cannot release this call
    /// (a task scope offered for a payment, a high-risk rule or a quorum above one).
    Missing,
    /// The proof covers other bytes than the request about to be sent.
    HashMismatch,
    /// The request or the statement is past `exp` plus the 120 s tolerance.
    Expired,
    /// The nonce, the `ExecRequest.id` or the task scope's last use was already consumed.
    Replayed,
    /// Signed by a key the pin store does not hold. A key the cloud names counts as nothing.
    UnknownKey,
    /// Signed by a pinned key whose tier is below the rule's.
    LowTier,
    /// A signature, its passkey evidence or the statement around it does not verify.
    BadSignature,
    /// Valid signatures from fewer distinct people than the quorum.
    TooFew,
    /// No pinned, active approver exists (or the pin file failed its MAC): nobody can approve.
    NoApprover,
}

impl Reason {
    /// The wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::HashMismatch => "hash_mismatch",
            Self::Expired => "expired",
            Self::Replayed => "replayed",
            Self::UnknownKey => "unknown_key",
            Self::LowTier => "low_tier",
            Self::BadSignature => "bad_signature",
            Self::TooFew => "too_few",
            Self::NoApprover => "no_approver",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refusal: a code from `bma-types`, and for an approval refusal its reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct Refusal {
    /// The `X_` code on the wire.
    pub code: Code,
    /// `meta.reason`, set for `X_HELPER_APPROVAL_REFUSED`.
    pub reason: Option<Reason>,
}

impl Refusal {
    /// `X_HELPER_APPROVAL_REFUSED` with its reason.
    #[must_use]
    pub const fn approval(reason: Reason) -> Self {
        Self {
            code: Code::HelperApprovalRefused,
            reason: Some(reason),
        }
    }

    /// Any other code, without a reason.
    #[must_use]
    pub const fn code(code: Code) -> Self {
        Self { code, reason: None }
    }
}

impl From<Reason> for Refusal {
    fn from(reason: Reason) -> Self {
        Self::approval(reason)
    }
}
