//! [`KeyError`]: why a key service call failed. No variant carries bytes, names or causes: a
//! refusal never echoes what it refused.

use bma_types::Code;

/// A failed key service call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The service did not answer, answered too slowly, throttled, or failed on its side. Retry
    /// later.
    #[error("the key service is unavailable")]
    Unavailable,
    /// A precondition did not hold: a create-only write found an object, a compare-and-swap found
    /// another generation. Nothing was written.
    #[error("the key store object changed")]
    Conflict,
    /// The service refused this identity.
    #[error("the key service refused this identity")]
    Denied,
    /// The input is malformed, or a wrapped key does not open under this additional data.
    #[error("the key service input is invalid")]
    Invalid,
}

impl KeyError {
    /// The refusal code a caller reports: [`Code::SecretSourceUnavailable`] when the service is
    /// unavailable, [`Code::SecretDecryptFailed`] otherwise.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            KeyError::Unavailable => Code::SecretSourceUnavailable,
            KeyError::Conflict | KeyError::Denied | KeyError::Invalid => Code::SecretDecryptFailed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_error_has_its_code() {
        assert_eq!(KeyError::Unavailable.code(), Code::SecretSourceUnavailable);
        for error in [KeyError::Conflict, KeyError::Denied, KeyError::Invalid] {
            assert_eq!(error.code(), Code::SecretDecryptFailed);
        }
    }
}
