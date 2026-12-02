//! `classify`: every row of the address table in slice 104/04, IPv4 and IPv6, and the IPv6
//! forms that carry an IPv4 address.

#![allow(clippy::unwrap_used)]

use std::net::IpAddr;

use bma_broker::{AddrClass, Cidr, classify};
use bma_types::Code;

fn class(ip: &str) -> AddrClass {
    classify(ip.parse::<IpAddr>().unwrap())
}

#[test]
fn every_row_of_the_table() {
    use AddrClass::*;
    let rows = [
        // Metadata
        ("169.254.169.254", Metadata),
        ("169.254.170.2", Metadata),
        ("100.100.100.200", Metadata),
        ("fd00:ec2::254", Metadata),
        // Loopback
        ("127.0.0.1", Loopback),
        ("127.255.255.254", Loopback),
        ("::1", Loopback),
        // Private
        ("10.0.0.1", Private),
        ("10.255.255.255", Private),
        ("172.16.0.1", Private),
        ("172.31.255.255", Private),
        ("192.168.1.1", Private),
        ("100.64.0.1", Private),
        ("100.127.255.255", Private),
        ("fc00::1", Private),
        ("fd12:3456::1", Private),
        // Link-local
        ("169.254.0.1", LinkLocal),
        ("169.254.255.255", LinkLocal),
        ("fe80::1", LinkLocal),
        ("febf::1", LinkLocal),
        // Reserved
        ("0.0.0.0", Reserved),
        ("0.1.2.3", Reserved),
        ("192.0.0.1", Reserved),
        ("192.0.2.1", Reserved),
        ("198.18.0.1", Reserved),
        ("198.19.255.255", Reserved),
        ("198.51.100.1", Reserved),
        ("203.0.113.1", Reserved),
        ("224.0.0.1", Reserved),
        ("239.255.255.255", Reserved),
        ("240.0.0.1", Reserved),
        ("255.255.255.255", Reserved),
        ("::", Reserved),
        ("2001:db8::1", Reserved),
        ("ff02::1", Reserved),
        // Public, just outside the ranges
        ("23.0.0.1", Public),
        ("172.32.0.1", Public),
        ("172.15.255.255", Public),
        ("100.63.255.255", Public),
        ("100.128.0.1", Public),
        ("198.20.0.1", Public),
        ("11.0.0.1", Public),
        ("2600::1", Public),
        ("fec0::1", Reserved),
    ];
    for (ip, expected) in rows {
        assert_eq!(class(ip), expected, "{ip}");
    }
}

#[test]
fn ipv6_that_carries_ipv4_is_classified_by_the_ipv4_inside() {
    use AddrClass::*;
    let rows = [
        ("::ffff:169.254.169.254", Metadata),
        ("64:ff9b::a9fe:a9fe", Metadata),
        ("::ffff:127.0.0.1", Loopback),
        ("::ffff:10.0.0.1", Private),
        ("64:ff9b::a00:1", Private),
        ("::ffff:23.0.0.1", Public),
        ("64:ff9b::1700:1", Public),
        // 6to4: 2002:AABB:CCDD::/48 carries AA.BB.CC.DD.
        ("2002:a9fe:a9fe::1", Metadata),
        ("2002:7f00:1::1", Loopback),
        ("2002:1700:1::1", Public),
        // Teredo: the server in bits 32 to 63, the client inverted in the last 32.
        ("2001:0:1700:1::5601:5601", Metadata),
        ("2001:0:1700:1::80ff:fffe", Loopback),
        ("2001:0:7f00:1::e8ff:fffe", Loopback),
        ("2001:0:1700:1::e8ff:fffe", Public),
        // IPv4-compatible and other space outside global unicast.
        ("::7f00:1", Reserved),
        ("100::1", Reserved),
    ];
    for (ip, expected) in rows {
        assert_eq!(class(ip), expected, "{ip}");
    }
}

#[test]
fn cidrs_parse_and_hold_their_range_only() {
    let pods: Cidr = "10.42.0.0/16".parse().unwrap();
    assert!(pods.contains("10.42.7.9".parse().unwrap()));
    assert!(!pods.contains("10.43.0.1".parse().unwrap()));
    assert!(!pods.contains("::ffff:10.42.0.1".parse().unwrap()));
    let v6: Cidr = "fd00:10::/108".parse().unwrap();
    assert!(v6.contains("fd00:10::1".parse().unwrap()));
    let all: Cidr = "0.0.0.0/0".parse().unwrap();
    assert!(all.contains("23.0.0.1".parse().unwrap()));
    for bad in ["10.0.0.0", "10.0.0.0/33", "::/129", "x/8", "10.0.0.0/-1"] {
        assert_eq!(bad.parse::<Cidr>(), Err(Code::HostUrlInvalid), "{bad}");
    }
}
