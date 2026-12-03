//! [`classify`]: what kind of address an IP is, so a profile can refuse private, loopback,
//! link-local, metadata and reserved destinations.
//!
//! An IPv6 address that carries an IPv4 address (mapped, NAT64, 6to4, Teredo) is classified by
//! the IPv4 inside; for Teredo, the worse of the server and the client address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The class of an address, from best to worst. The order is the one `max` uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddrClass {
    /// Routable on the public internet.
    Public,
    /// A private range: RFC 1918, carrier-grade NAT, unique local IPv6.
    Private,
    /// This machine.
    Loopback,
    /// Link-local: never reachable through a router.
    LinkLocal,
    /// Unspecified, documentation, benchmarking, multicast, future use.
    Reserved,
    /// A cloud instance metadata service.
    Metadata,
}

/// The class of `ip`. See the module comment for embedded IPv4.
#[must_use]
pub fn classify(ip: IpAddr) -> AddrClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

const V4_METADATA: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// `(network, prefix length, class)`. The first row that contains the address wins, so the
/// narrow rows come before the wide ones.
const V4_RANGES: [([u8; 4], u8, AddrClass); 15] = [
    ([127, 0, 0, 0], 8, AddrClass::Loopback),
    ([10, 0, 0, 0], 8, AddrClass::Private),
    ([172, 16, 0, 0], 12, AddrClass::Private),
    ([192, 168, 0, 0], 16, AddrClass::Private),
    ([100, 64, 0, 0], 10, AddrClass::Private),
    ([169, 254, 0, 0], 16, AddrClass::LinkLocal),
    ([0, 0, 0, 0], 8, AddrClass::Reserved),
    ([192, 0, 0, 0], 24, AddrClass::Reserved),
    ([192, 0, 2, 0], 24, AddrClass::Reserved),
    ([198, 18, 0, 0], 15, AddrClass::Reserved),
    ([198, 51, 100, 0], 24, AddrClass::Reserved),
    ([203, 0, 113, 0], 24, AddrClass::Reserved),
    ([224, 0, 0, 0], 4, AddrClass::Reserved),
    ([240, 0, 0, 0], 4, AddrClass::Reserved),
    // 255.255.255.255 is inside 240.0.0.0/4; listed for the reader.
    ([255, 255, 255, 255], 32, AddrClass::Reserved),
];

fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    if V4_METADATA.contains(&ip) {
        return AddrClass::Metadata;
    }
    let bits = u32::from(ip);
    V4_RANGES
        .iter()
        .find(|(net, len, _)| in_prefix(bits.into(), u32::from_be_bytes(*net).into(), *len, 32))
        .map_or(AddrClass::Public, |(_, _, class)| *class)
}

const V6_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

const V6_RANGES: [(u128, u8, AddrClass); 6] = [
    (1, 128, AddrClass::Loopback),
    (0, 128, AddrClass::Reserved),
    (0xfc00 << 112, 7, AddrClass::Private),
    (0xfe80 << 112, 10, AddrClass::LinkLocal),
    (0x2001_0db8 << 96, 32, AddrClass::Reserved),
    (0xff00 << 112, 8, AddrClass::Reserved),
];

/// IPv6 outside the listed ranges is public only inside global unicast, `2000::/3`.
/// Everything else (`::/96` compatibility addresses, discard, ORCHID, unassigned space) is
/// reserved: refuse what is not known to be routable.
fn classify_v6(ip: Ipv6Addr) -> AddrClass {
    if ip == V6_METADATA {
        return AddrClass::Metadata;
    }
    let bits = u128::from(ip);
    if let Some((_, _, class)) = V6_RANGES
        .iter()
        .find(|(net, len, _)| in_prefix(bits, *net, *len, 128))
    {
        return *class;
    }
    if let Some(worst) = embedded_v4(ip).into_iter().map(classify_v4).max() {
        return worst;
    }
    if in_prefix(bits, 0x2000 << 112, 3, 128) {
        AddrClass::Public
    } else {
        AddrClass::Reserved
    }
}

/// The IPv4 addresses an IPv6 address carries: IPv4-mapped (`::ffff:0:0/96`) and NAT64
/// (`64:ff9b::/96`, which DNS64 networks synthesize) in the last 32 bits, 6to4 (`2002::/16`) in
/// bits 16 to 47, Teredo (`2001::/32`) the server in bits 32 to 63 and the client inverted in the
/// last 32. Empty for any other address.
pub(crate) fn embedded_v4(ip: Ipv6Addr) -> Vec<Ipv4Addr> {
    let bits = u128::from(ip);
    let word = |shift: u32| Ipv4Addr::from(((bits >> shift) & 0xffff_ffff) as u32);
    if in_prefix(bits, 0xffff << 32, 96, 128) || in_prefix(bits, 0x0064_ff9b << 96, 96, 128) {
        vec![word(0)]
    } else if in_prefix(bits, 0x2002 << 112, 16, 128) {
        vec![word(80)]
    } else if in_prefix(bits, 0x2001_0000 << 96, 32, 128) {
        vec![word(64), Ipv4Addr::from(!u32::from(word(0)))]
    } else {
        Vec::new()
    }
}

/// True when the top `len` bits of `addr` equal those of `net`, for a `width`-bit address.
pub(crate) fn in_prefix(addr: u128, net: u128, len: u8, width: u8) -> bool {
    if len == 0 {
        return true;
    }
    let shift = u32::from(width.saturating_sub(len));
    (addr >> shift) == (net >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_length_prefix_holds_everything() {
        assert!(in_prefix(12345, 0, 0, 32));
    }
}
