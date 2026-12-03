//! The one refusal of this crate. It names the field and the rule, never the value: a refused
//! request may carry what a person did not mean to send.

use bma_types::Code;

/// A request, or a digest input, that has no canonical form.
///
/// `Display` prints `field: reason`. The field is a key of the request or a path into a digest
/// input (`arguments.n[0]`, `params[2]`); the reason is a short phrase naming the broken rule.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct Fault {
    field: String,
    reason: String,
}

impl Fault {
    /// A refusal of `field` for breaking the rule `reason`.
    #[must_use]
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }

    /// The key or path that broke a rule.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// The rule, as a short phrase: "uppercase host", "missing key".
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The refusal code: always [`Code::CanonicalInvalid`].
    #[must_use]
    pub const fn code(&self) -> Code {
        Code::CanonicalInvalid
    }
}

/// Shorthand for an `Err` of a new [`Fault`].
pub(crate) fn refuse<T>(field: impl Into<String>, reason: impl Into<String>) -> Result<T, Fault> {
    Err(Fault::new(field, reason))
}
