//! [`Status`]: how a call ended, chosen by its code.

use bma_types::Code;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The call ran. An upstream 4xx or 5xx is `ok` with `http.status` set: the agent decides.
    Ok,
    /// A policy outcome: not bound, not granted, read only.
    Refused,
    /// A failure: a timeout, an unreachable host, a source that did not answer.
    Error,
}

impl Status {
    /// `refused` for a policy code, `error` for a failure. Exhaustive: a new code must choose.
    #[must_use]
    pub fn of(code: Code) -> Self {
        use Code::*;
        match code {
            HostDns
            | HostTls
            | HostTimeout
            | HostUnreachable
            | HostProxyUnreachable
            | SecretSourceUnavailable
            | SecretLocked
            | SqlTimeout
            | SqlConnect
            | HelperOffline
            | HelperTimeout
            | HelperBusy
            | HelperKeystoreUnavailable
            | BrokerDraining => Self::Error,
            CanonicalInvalid
            | HostUrlInvalid
            | HostScheme
            | HostNotBound
            | HostMethodNotAllowed
            | HostPathNotAllowed
            | HostPrivateAddress
            | HostRedirectUnbound
            | HostRedirectLimit
            | HostResponseTooLarge
            | HostProxyRefused
            | SecretNotFound
            | SecretRevoked
            | SecretExpired
            | SecretNotGranted
            | SecretBindingMismatch
            | SecretFormatUnsupported
            | SecretVersionConflict
            | SecretReferenceInvalid
            | SecretDecryptFailed
            | SecretValueInvalid
            | SecretPassphraseWeak
            | SecretEntryKeyStale
            | SqlUnparseable
            | SqlMultiStatement
            | SqlReadOnly
            | SqlRemoves
            | SqlDialect
            | SqlLoginRefused
            | BrokerRequestInvalid
            | BrokerRequestExpired
            | BrokerRequestReplayed
            | BrokerHandleNotFound
            | BrokerUnauthorized
            | BrokerBodyTooLarge
            | HelperRequired
            | HelperRevoked
            | HelperUpdateRequired
            | HelperUnsupported
            | HelperEnrolmentExpired
            | HelperEnrolmentInvalid
            | HelperPaused
            | HelperSandboxUnavailable
            | HelperMcpUnpinned
            | HelperApprovalRefused
            | HelperGateSignature
            | HelperKeyNotPinned
            | HelperPathRefused
            | HelperFrameTooLarge
            | HelperRunLimit
            | HelperGateSetBehind
            | HelperSignedOut
            | HelperSignInFailed
            | HelperRunHandleRefused
            | HelperNotFound
            | HelperNameInvalid
            | RateLimited => Self::Refused,
        }
    }
}
