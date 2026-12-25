//! [`Profile`]: which address classes a dial may reach, in the cloud sidecar, on a helper or in
//! the browser extension, and which [`CapabilitySet`] that place declares.

use std::net::IpAddr;
use std::str::FromStr;

use bma_types::Code;

use crate::addr::{AddrClass, classify, embedded_v4, in_prefix};
use crate::capability::{CapabilitySet, EXTENSION, HELPER_HERE, SIDECAR};

/// An address range, `10.42.0.0/16` or `fd00:10::/108`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    len: u8,
}

impl Cidr {
    /// True when `ip` is inside the range. An IPv4 range never holds an IPv6 address.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                in_prefix(u32::from(ip).into(), u32::from(net).into(), self.len, 32)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => in_prefix(ip.into(), net.into(), self.len, 128),
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = Code;

    /// `<address>/<length>`. A length past the address width is [`Code::HostUrlInvalid`].
    fn from_str(text: &str) -> Result<Self, Code> {
        let (net, len) = text.split_once('/').ok_or(Code::HostUrlInvalid)?;
        let net = IpAddr::from_str(net).map_err(|_| Code::HostUrlInvalid)?;
        let len = u8::from_str(len).map_err(|_| Code::HostUrlInvalid)?;
        let width = if net.is_ipv4() { 32 } else { 128 };
        if len > width {
            return Err(Code::HostUrlInvalid);
        }
        Ok(Self { net, len })
    }
}

/// Where the broker runs, and so which addresses it may dial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Profile {
    /// The cloud sidecar: public addresses only, and none inside `deny` (the cluster's pod and
    /// service ranges, `BROKER_DENY_CIDRS`, read by the binary).
    Cloud {
        /// Ranges refused on top of the address classes.
        deny: Vec<Cidr>,
    },
    /// The desktop helper: public addresses, and loopback or private ones only when the sealed
    /// binding allows private addresses and the person marked the connection local on this PC.
    /// The cloud can set neither.
    Helper {
        /// The person marked this connection local at this PC (`105/18`).
        local_marked: bool,
    },
    /// The Chrome extension (104/23): the browser resolves and dials, so nothing can be pinned
    /// and no redirect followed. Public addresses only; its [`CapabilitySet`] is the reduced one.
    /// A native executor built with it refuses what the WebAssembly core would, so the
    /// refusals are tested natively too.
    Extension,
}

impl Profile {
    /// Whether this profile may dial `ip` for a binding with `allow_private`. Metadata,
    /// link-local and reserved addresses are never admitted.
    #[must_use]
    pub fn admits(&self, ip: IpAddr, allow_private: bool) -> bool {
        match (self, classify(ip)) {
            (Profile::Cloud { deny }, AddrClass::Public) => {
                !deny.iter().any(|cidr| denies(cidr, ip))
            }
            (Profile::Helper { .. } | Profile::Extension, AddrClass::Public) => true,
            (Profile::Helper { local_marked }, AddrClass::Loopback | AddrClass::Private) => {
                *local_marked && allow_private
            }
            _ => false,
        }
    }
}

impl Profile {
    /// The declared capabilities of this place (`proto/capabilities.v1.json`), less what this
    /// system has no part for yet.
    #[must_use]
    pub const fn capabilities(&self) -> &'static CapabilitySet {
        match self {
            Profile::Cloud { .. } => &SIDECAR,
            Profile::Helper { .. } => &HELPER_HERE,
            Profile::Extension => &EXTENSION,
        }
    }
}

/// True when `cidr` holds `ip`, or the IPv4 address an IPv6 `ip` carries (mapped, NAT64, 6to4,
/// Teredo): a denied range is denied in every spelling.
fn denies(cidr: &Cidr, ip: IpAddr) -> bool {
    cidr.contains(ip)
        || match ip {
            IpAddr::V6(v6) => embedded_v4(v6)
                .into_iter()
                .any(|v4| cidr.contains(IpAddr::V4(v4))),
            IpAddr::V4(_) => false,
        }
}
