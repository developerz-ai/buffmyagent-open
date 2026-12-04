//! Org to source address (slice 22, step 2). Each org leaves from one of the configured
//! addresses, chosen by rendezvous hashing over (org, address): adding an address moves only the
//! orgs that now score highest on it. A staff override wins; nothing else moves an org.
//!
//! The chosen address is bound through the [`Connect`] seam ([`FromSource`]), so a test network
//! still routes and records it. An org is never moved to another address because a service
//! limited or blocked it (step 7): the pin reads no health fact.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bma_types::{Code, OrgId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dial::{Connect, Connecting};

/// The most staff overrides one table holds.
pub const MAX_PIN_OVERRIDES: usize = 10_000;

/// Why staff moved an org. A code from this list goes on the app's audit row; no free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinReason {
    /// The org's traffic is kept apart from the orgs it shared an address with.
    AbuseIsolation,
    /// A provider blocked the address the org was on.
    ProviderBlock,
    /// The org asked for a stable, known address (an allow list on their side).
    CustomerRequest,
    /// Load moved between addresses.
    CapacityRebalance,
    /// An incident in progress.
    IncidentResponse,
}

/// One staff override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinOverride {
    /// The org.
    pub org: OrgId,
    /// One of the configured addresses.
    pub address: IpAddr,
    /// Why.
    pub reason: PinReason,
}

/// The configured addresses and the staff overrides.
#[derive(Clone, Debug, Default)]
pub struct Pins {
    addrs: Vec<IpAddr>,
    overrides: HashMap<OrgId, PinOverride>,
}

impl Pins {
    /// Pins over `addrs` (`BROKER_EGRESS_ADDRS`), duplicates dropped, with no override.
    #[must_use]
    pub fn new(addrs: &[IpAddr]) -> Self {
        let mut unique = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if !unique.contains(addr) {
                unique.push(*addr);
            }
        }
        Self {
            addrs: unique,
            overrides: HashMap::new(),
        }
    }

    /// The configured addresses.
    #[must_use]
    pub fn addrs(&self) -> &[IpAddr] {
        &self.addrs
    }

    /// The address `org` leaves from: its override, else the highest rendezvous score. `None`
    /// when no address is configured (the node's own, allowed only by `BROKER_ALLOW_NODE_EGRESS`).
    #[must_use]
    pub fn source(&self, org: OrgId) -> Option<IpAddr> {
        if let Some(pinned) = self.overrides.get(&org) {
            return Some(pinned.address);
        }
        self.addrs
            .iter()
            .max_by_key(|addr| (score(org, **addr), **addr))
            .copied()
    }

    /// Replaces the overrides with `overrides`: the whole table, as the app holds it.
    ///
    /// # Errors
    ///
    /// [`Code::BrokerRequestInvalid`] for an address that is not configured, an org named twice
    /// or more than [`MAX_PIN_OVERRIDES`]. Nothing changes then.
    pub fn set_overrides(&mut self, overrides: &[PinOverride]) -> Result<(), Code> {
        if overrides.len() > MAX_PIN_OVERRIDES {
            return Err(Code::BrokerRequestInvalid);
        }
        let mut table = HashMap::with_capacity(overrides.len());
        for pin in overrides {
            if !self.addrs.contains(&pin.address) || table.insert(pin.org, *pin).is_some() {
                return Err(Code::BrokerRequestInvalid);
            }
        }
        self.overrides = table;
        Ok(())
    }

    /// The overrides, sorted by org.
    #[must_use]
    pub fn overrides(&self) -> Vec<PinOverride> {
        let mut all: Vec<PinOverride> = self.overrides.values().copied().collect();
        all.sort_by_key(|pin| pin.org);
        all
    }
}

/// The rendezvous score of `org` on `addr`: the first 8 bytes of SHA-256 over both.
fn score(org: OrgId, addr: IpAddr) -> u64 {
    let mut hash = Sha256::new();
    hash.update(org.as_u128().to_be_bytes());
    match addr {
        IpAddr::V4(v4) => hash.update(v4.octets()),
        IpAddr::V6(v6) => hash.update(v6.octets()),
    }
    let digest = hash.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

/// A [`Connect`] that leaves from one local address: every connection `inner` opens is bound to
/// `source` first ([`Connect::connect_from`]). One per call, for the org's pinned address.
pub struct FromSource {
    inner: Arc<dyn Connect>,
    source: IpAddr,
}

impl FromSource {
    /// `inner`, bound to `source`.
    #[must_use]
    pub fn new(inner: Arc<dyn Connect>, source: IpAddr) -> Self {
        Self { inner, source }
    }
}

impl Connect for FromSource {
    fn connect(&self, addr: SocketAddr) -> Connecting {
        self.inner.connect_from(addr, self.source)
    }

    /// The pinned address wins over any other: a call never leaves from two.
    fn connect_from(&self, addr: SocketAddr, _source: IpAddr) -> Connecting {
        self.inner.connect_from(addr, self.source)
    }
}
