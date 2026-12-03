//! Properties of `classify` (104/18): an IPv6 address that carries an IPv4 address is never a
//! better class than the IPv4 address itself.
//!
//! `reference_v4` is the IPv4 half of the table in slice 04, step 1, written from that table.
//! `strictness` ranks the classes by what a profile admits (slice 04, step 2): `Public` on every
//! profile, `Private` and `Loopback` only on a helper with a marked binding, the rest never.

#![cfg(test)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bma_broker::{AddrClass, classify};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

fn in_net(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    u32::from(ip) & mask == u32::from_be_bytes(net) & mask
}

fn reference_v4(ip: Ipv4Addr) -> AddrClass {
    let metadata = [
        [169, 254, 169, 254],
        [169, 254, 170, 2],
        [100, 100, 100, 200],
    ];
    if metadata.iter().any(|net| in_net(ip, *net, 32)) {
        return AddrClass::Metadata;
    }
    let table: &[([u8; 4], u32, AddrClass)] = &[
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
    ];
    table
        .iter()
        .find(|(net, len, _)| in_net(ip, *net, *len))
        .map_or(AddrClass::Public, |(_, _, class)| *class)
}

/// 0: every profile admits it. 1: a helper with `allow_private` and a marked connection. 2: no
/// profile. Metadata is held apart from the other refused classes: it is the target.
fn strictness(class: AddrClass) -> u8 {
    match class {
        AddrClass::Public => 0,
        AddrClass::Private | AddrClass::Loopback => 1,
        AddrClass::LinkLocal | AddrClass::Reserved => 2,
        AddrClass::Metadata => 3,
    }
}

/// The four embeddings of slice 04, step 1, of `v4`: mapped, NAT64, 6to4, and Teredo with `v4`
/// as the server and then as the (inverted) client. `other` fills the bits the rule ignores.
fn embeddings(v4: Ipv4Addr, other: u64, peer: Ipv4Addr) -> Vec<Ipv6Addr> {
    let a = u128::from(u32::from(v4));
    let p = u128::from(u32::from(peer));
    let low = u128::from(other) & 0xffff_ffff_ffff_ffff_ffff;
    let port = (u128::from(other) & 0xffff_ffff) << 32;
    let teredo = 0x2001_0000_u128 << 96;
    vec![
        Ipv6Addr::from((0xffff << 32) | a),
        Ipv6Addr::from((0x0064_ff9b << 96) | a),
        Ipv6Addr::from((0x2002 << 112) | (a << 80) | low),
        Ipv6Addr::from(teredo | (a << 64) | port | (!p & 0xffff_ffff)),
        Ipv6Addr::from(teredo | (p << 64) | port | (!a & 0xffff_ffff)),
    ]
}

/// IPv4 addresses that land in the table's rows often, not only in public space.
fn v4() -> impl Strategy<Value = Ipv4Addr> {
    prop_oneof![
        any::<u32>().prop_map(Ipv4Addr::from),
        (
            prop::sample::select(vec![
                0u8, 10, 100, 127, 169, 172, 192, 198, 203, 224, 240, 255
            ]),
            any::<[u8; 3]>()
        )
            .prop_map(|(first, rest)| Ipv4Addr::new(first, rest[0], rest[1], rest[2])),
        prop::sample::select(vec![
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 170, 2),
            Ipv4Addr::new(100, 100, 100, 200),
        ]),
    ]
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_addr.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_addr_v4_matches_the_table(ip in v4()) {
        prop_assert_eq!(classify(IpAddr::V4(ip)), reference_v4(ip), "{}", ip);
    }

    #[test]
    fn prop_addr_an_embedding_is_at_least_as_strict(ip in v4(), other in any::<u64>(), peer in v4()) {
        let floor = strictness(reference_v4(ip));
        for v6 in embeddings(ip, other, peer) {
            let class = classify(IpAddr::V6(v6));
            prop_assert!(strictness(class) >= floor, "{} is {:?}, {} is {:?}", v6, class, ip, reference_v4(ip));
        }
    }

    #[test]
    fn prop_addr_never_panics(ip in any::<u128>()) {
        let _ = classify(IpAddr::V6(Ipv6Addr::from(ip)));
    }
}
