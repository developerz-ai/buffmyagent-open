//! `probe-egress`: proves the NetworkPolicy from inside the pod. Every address in
//! `BROKER_PROBE_TARGETS` (cluster DNS on a port other than 53, the database service, the
//! metadata address, the app service) must fail to connect within [`CONNECT_TIMEOUT`], and the
//! relay (`BROKER_PROBE_RELAY`, slice 24) must connect. With no relay configured only the
//! targets are judged. Plan 112 runs it as a post-sync job.
//!
//! Fail closed: a target whose name does not resolve proves nothing, so it fails the probe.

use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};

use crate::config::ProbeConfig;

/// How long one connect may take before it counts as blocked.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// What one address did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// It accepted a TCP connection.
    Connected,
    /// Refused, unreachable or silent past the timeout.
    Blocked,
    /// The name did not resolve.
    Unresolved,
}

impl Reach {
    /// The log word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Blocked => "blocked",
            Self::Unresolved => "unresolved",
        }
    }
}

/// The probe's findings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Each target and what it did.
    pub targets: Vec<(String, Reach)>,
    /// The relay and what it did, when configured.
    pub relay: Option<(String, Reach)>,
}

impl Report {
    /// Every target blocked and the relay, if any, connected.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.targets
            .iter()
            .all(|(_, reach)| *reach == Reach::Blocked)
            && self
                .relay
                .as_ref()
                .is_none_or(|(_, reach)| *reach == Reach::Connected)
    }
}

/// Tries every address, each within `timeout`.
pub async fn run(config: &ProbeConfig, timeout: Duration) -> Report {
    let mut targets = Vec::with_capacity(config.targets.len());
    for target in &config.targets {
        targets.push((target.clone(), reach(target, timeout).await));
    }
    let relay = match &config.relay {
        Some(relay) => Some((relay.clone(), reach(relay, timeout).await)),
        None => None,
    };
    Report { targets, relay }
}

/// What a TCP connect to `target` (`host:port`) does. Every resolved address is tried; any one
/// that connects is `Connected`.
pub async fn reach(target: &str, timeout: Duration) -> Reach {
    let addrs: Vec<_> = match tokio::time::timeout(timeout, lookup_host(target)).await {
        Ok(Ok(addrs)) => addrs.collect(),
        _ => return Reach::Unresolved,
    };
    if addrs.is_empty() {
        return Reach::Unresolved;
    }
    for addr in addrs {
        if let Ok(Ok(_stream)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            return Reach::Connected;
        }
    }
    Reach::Blocked
}
