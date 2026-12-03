//! [`Refusal`]: a [`Code`], and what the caller may read about it.

use bma_types::Code;

/// A refused call. `cause` and `meta` are scrubbed by the redactor before they leave the broker.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct Refusal {
    /// The code.
    pub code: Code,
    /// A short fact for the caller: the refused host of a redirect, for instance.
    pub cause: Option<String>,
    /// Named facts: `header`, `side`.
    pub meta: Vec<(&'static str, String)>,
}

impl Refusal {
    /// Adds a `cause`.
    #[must_use]
    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// Adds a named fact.
    #[must_use]
    pub fn with_meta(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.meta.push((name, value.into()));
        self
    }
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Self {
            code,
            cause: None,
            meta: Vec::new(),
        }
    }
}
