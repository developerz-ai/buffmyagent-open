//! The taint flag vocabulary, returned in `ExecResult.flags`. Flags never block here: bound
//! connections keep running after taint (owner decision Q4).

use serde::Serialize;

/// One flag on a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    /// Always set on a connector response: the gateway wraps it as untrusted.
    UntrustedContent,
    /// The session is tainted and this call is an open fetch: no credential and no binding.
    TaintedUnboundHost,
    /// At least one secret form was replaced.
    Redacted,
    /// The dial used a private or loopback address.
    BindingPrivate,
    /// Every hop went through the connection's own proxy (104/20).
    ViaProxy,
    /// The proxy failed and the person's `fallback_direct` sent a hop direct (104/20).
    ProxyFallbackUsed,
}

/// What the flags are computed from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaintFacts {
    /// `ExecRequest.session_tainted`.
    pub session_tainted: bool,
    /// The call carried a credential.
    pub credential: bool,
    /// The call was checked against a binding.
    pub bound: bool,
    /// Replacements by the redactor, over headers, URL and body.
    pub redactions: u64,
    /// Any hop dialed a private or loopback address.
    pub dialed_private: bool,
    /// A proxy was set and no hop left it.
    pub via_proxy: bool,
    /// A hop went direct after the proxy failed, because the person allowed it.
    pub proxy_fallback: bool,
}

/// The flags for a finished call, in a fixed order.
#[must_use]
pub fn flags(facts: TaintFacts) -> Vec<Flag> {
    let mut flags = vec![Flag::UntrustedContent];
    if facts.session_tainted && !facts.credential && !facts.bound {
        flags.push(Flag::TaintedUnboundHost);
    }
    if facts.redactions > 0 {
        flags.push(Flag::Redacted);
    }
    if facts.dialed_private {
        flags.push(Flag::BindingPrivate);
    }
    if facts.via_proxy {
        flags.push(Flag::ViaProxy);
    }
    if facts.proxy_fallback {
        flags.push(Flag::ProxyFallbackUsed);
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_flag_has_its_condition() {
        assert_eq!(flags(TaintFacts::default()), [Flag::UntrustedContent]);
        let open_fetch = TaintFacts {
            session_tainted: true,
            ..TaintFacts::default()
        };
        assert_eq!(
            flags(open_fetch),
            [Flag::UntrustedContent, Flag::TaintedUnboundHost]
        );
        let bound = TaintFacts {
            session_tainted: true,
            bound: true,
            redactions: 2,
            dialed_private: true,
            ..TaintFacts::default()
        };
        assert_eq!(
            flags(bound),
            [Flag::UntrustedContent, Flag::Redacted, Flag::BindingPrivate]
        );
        let proxied = TaintFacts {
            via_proxy: true,
            proxy_fallback: true,
            ..TaintFacts::default()
        };
        assert_eq!(
            flags(proxied),
            [
                Flag::UntrustedContent,
                Flag::ViaProxy,
                Flag::ProxyFallbackUsed
            ]
        );
        assert_eq!(
            serde_json::to_string(&Flag::TaintedUnboundHost).unwrap(),
            "\"tainted_unbound_host\""
        );
    }
}
