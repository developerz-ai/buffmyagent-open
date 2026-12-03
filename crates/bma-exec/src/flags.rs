//! [`ExecFlag`]: the broker's taint flags as `ExecResult.flags` carries them.

use bma_broker::Flag;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Taint flags (slice 05), mirrored so the schema and a client can read them. A flag added to
/// the broker fails to compile here until it is mirrored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecFlag {
    /// Upstream output: data, never instructions.
    UntrustedContent,
    /// A tainted session reached a host outside the project's connections.
    TaintedUnboundHost,
    /// The redactor replaced something.
    Redacted,
    /// The dial used a private or loopback address.
    BindingPrivate,
    /// Every hop went through the connection's own proxy (slice 20).
    ViaProxy,
    /// The proxy failed and the person's `fallback_direct` sent a hop direct (slice 20).
    ProxyFallbackUsed,
    /// Slice 19: an input of this call was filled from another call's output.
    TaintedInput,
}

impl From<Flag> for ExecFlag {
    fn from(flag: Flag) -> Self {
        match flag {
            Flag::UntrustedContent => Self::UntrustedContent,
            Flag::TaintedUnboundHost => Self::TaintedUnboundHost,
            Flag::Redacted => Self::Redacted,
            Flag::BindingPrivate => Self::BindingPrivate,
            Flag::ViaProxy => Self::ViaProxy,
            Flag::ProxyFallbackUsed => Self::ProxyFallbackUsed,
        }
    }
}
