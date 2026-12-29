//! The sealed binding and injection go through the broker's own rules: what the broker would
//! refuse at use is refused at resolution.
#![cfg(test)]

use bma_broker::{BoundUrl, Injection as Broker};
use bma_resolve::convert::{binding, injection};
use bma_types::{BasicKey, Code};
use bma_vault::{Injection, ItemBinding};

fn sealed(hosts: &[&str], ports: &[u16]) -> ItemBinding {
    ItemBinding {
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        ports: ports.to_vec(),
        allow_private: false,
        database: None,
    }
}

#[test]
fn a_sealed_binding_is_the_brokers_binding() {
    let bound = binding(&sealed(&["*.example.com", "api.example.org"], &[443, 8443])).unwrap();
    let url = |text: &str| BoundUrl::parse(text).unwrap();
    assert!(bound.admits(&url("https://a.example.com/")));
    assert!(bound.admits(&url("https://api.example.org:8443/")));
    assert!(!bound.admits(&url("https://example.com/")));
    assert!(!bound.admits(&url("https://a.b.example.com/")));
    assert!(!bound.admits(&url("https://api.example.org:9443/")));
    // A pattern the broker refuses, such as a wildcard over a public suffix, is refused here.
    assert_eq!(
        binding(&sealed(&["*.com"], &[443])).unwrap_err(),
        Code::HostUrlInvalid
    );
}

#[test]
fn every_injection_kind_maps_and_the_brokers_rules_apply() {
    assert_eq!(injection(&Injection::Bearer), Ok(Broker::Bearer));
    assert_eq!(
        injection(&Injection::Header {
            name: "x-api-key".into(),
            prefix: "Token ".into()
        }),
        Ok(Broker::Header {
            name: "x-api-key".into(),
            prefix: "Token ".into()
        })
    );
    for kind in [
        Injection::Basic {
            username: "agent".into(),
        },
        Injection::Query { name: "key".into() },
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
    ] {
        assert!(injection(&kind).is_ok(), "{kind:?}");
    }
    for key in [BasicKey::Username, BasicKey::Both] {
        let sent = injection(&Injection::BasicPair { key });
        assert_eq!(sent, Ok(Broker::BasicPair { key }));
    }
    // The vault checks the shape; the broker refuses a header the caller may not set either.
    assert!(
        injection(&Injection::Header {
            name: "cookie".into(),
            prefix: String::new()
        })
        .is_err()
    );
}
