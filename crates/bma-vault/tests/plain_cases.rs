//! Every injection kind and binding form survives a seal and an open unchanged, and each field
//! rule refuses its failing case.
#![cfg(test)]

mod common;

use bma_types::{BasicKey, Code};
use bma_vault::{Injection, ItemKey, ItemPlain, open_item, seal_item};
use common::{ITEM, ORG, VALUE, address, pair_plain, stream, value_of, value_plain};

fn seal(plain: &ItemPlain) -> Result<Vec<u8>, Code> {
    seal_item(
        &address(ORG, ITEM, 1),
        plain,
        &ItemKey::from_bytes(&[3; 32]).unwrap(),
        &mut stream(1, 12),
    )
}

fn with_inject(inject: Injection) -> ItemPlain {
    let mut plain = value_plain(VALUE);
    plain.inject = inject;
    plain
}

#[test]
fn every_injection_kind_round_trips() {
    let kinds = [
        Injection::Bearer,
        Injection::Basic {
            username: "agent".into(),
        },
        Injection::Basic {
            username: String::new(),
        },
        Injection::Header {
            name: "x-api-key".into(),
            prefix: "Token ".into(),
        },
        Injection::Query {
            name: "api_key".into(),
        },
        Injection::AwsSigv4 {
            region: "eu-west-1".into(),
            service: "s3".into(),
        },
        Injection::SqlPassword,
        Injection::OauthAccessToken,
        Injection::Xoauth2,
        Injection::Env {
            name: "EXAMPLE_TOKEN".into(),
        },
        Injection::ProxyBasic {
            username: "proxy-user".into(),
        },
        Injection::Socks5Userpass {
            username: "proxy-user".into(),
        },
    ];
    for inject in kinds {
        let sealed = seal(&with_inject(inject.clone())).unwrap();
        let opened = open_item(
            &address(ORG, ITEM, 1),
            &sealed,
            &ItemKey::from_bytes(&[3; 32]).unwrap(),
        )
        .unwrap();
        assert_eq!(opened.inject, inject);
    }
}

#[test]
fn a_pair_is_sealed_whole_and_only_with_a_key_that_can_be_found_again() {
    let (username, both) = (BasicKey::Username, BasicKey::Both);
    let longest = format!("{}:", "k".repeat(256));
    for (pair, key) in [
        ("token:", username),
        ("token:x", username),
        ("token:pass:word", both),
        (longest.as_str(), username),
    ] {
        let sealed = seal(&pair_plain(pair, key)).unwrap();
        let item_key = ItemKey::from_bytes(&[3; 32]).unwrap();
        let opened = open_item(&address(ORG, ITEM, 1), &sealed, &item_key).unwrap();
        assert_eq!(opened.inject, Injection::BasicPair { key });
        assert_eq!(value_of(&opened), pair.as_bytes());
    }
    let too_long = format!("{}:", "k".repeat(257));
    for (pair, key) in [
        ("no-colon", username),
        (":password", username),
        ("abc:password", username),
        ("tok\nen:", username),
        (too_long.as_str(), username),
        ("token:", both),
        ("token:abc", both),
    ] {
        let refused = seal(&pair_plain(pair, key)).unwrap_err();
        assert_eq!(refused, Code::SecretValueInvalid, "{pair:?}");
    }
}

#[test]
fn every_injection_rule_refuses_its_case() {
    for inject in [
        Injection::Basic {
            username: "a:b".into(),
        },
        Injection::Basic {
            username: "a\nb".into(),
        },
        Injection::Header {
            name: String::new(),
            prefix: String::new(),
        },
        Injection::Header {
            name: "x-key".into(),
            prefix: "bad\r\n".into(),
        },
        Injection::Query { name: "a b".into() },
        Injection::AwsSigv4 {
            region: "EU".into(),
            service: "s3".into(),
        },
        Injection::AwsSigv4 {
            region: "eu".into(),
            service: String::new(),
        },
        Injection::Env {
            name: "lower".into(),
        },
        Injection::Env {
            name: "1TOKEN".into(),
        },
        Injection::ProxyBasic {
            username: String::new(),
        },
        Injection::ProxyBasic {
            username: "a:b".into(),
        },
        Injection::Socks5Userpass {
            username: "x".repeat(256),
        },
    ] {
        assert_eq!(
            seal(&with_inject(inject.clone())).unwrap_err(),
            Code::SecretValueInvalid,
            "{inject:?}"
        );
    }
}

#[test]
fn binding_forms_and_their_limits() {
    for hosts in [
        vec!["*.example.com"],
        vec!["[2001:db8::1]"],
        vec!["192.0.2.10"],
        vec!["a.example.com", "b.example.com"],
    ] {
        let mut plain = value_plain(VALUE);
        plain.binding.hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
        plain.binding.allow_private = true;
        assert!(seal(&plain).is_ok(), "{hosts:?}");
    }
    let refused: [(Vec<&str>, Vec<u16>); 6] = [
        (vec![], vec![443]),
        (vec!["api.example.com"], vec![]),
        (vec!["api.example.com"], vec![0]),
        (vec!["api.example.com"], vec![443, 443]),
        (vec!["[2001:DB8::1]"], vec![443]),
        (vec!["api.example.com/path"], vec![443]),
    ];
    for (hosts, ports) in refused {
        let mut plain = value_plain(VALUE);
        plain.binding.hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
        plain.binding.ports = ports.clone();
        assert_eq!(
            seal(&plain).unwrap_err(),
            Code::SecretValueInvalid,
            "{hosts:?} {ports:?}"
        );
    }
    let mut plain = value_plain(VALUE);
    plain.binding.database = Some(".hidden".into());
    assert_eq!(seal(&plain).unwrap_err(), Code::SecretValueInvalid);
    let mut plain = value_plain(VALUE);
    plain.tags = (0..17).map(|n| format!("t{n}")).collect();
    assert_eq!(
        seal(&plain).unwrap_err(),
        Code::SecretValueInvalid,
        "17 tags"
    );
    let mut plain = value_plain(VALUE);
    plain.created_at = 1 << 53;
    assert_eq!(seal(&plain).unwrap_err(), Code::SecretValueInvalid);
}
