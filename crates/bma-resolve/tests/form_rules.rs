//! A sealed form's rules cross from the vault to the broker as text (slice 104/27): every kind
//! the vault writes is one the broker reads to the same rule, and the fixtures of
//! `vectors/credential-forms/inject/` read on both sides.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use bma_broker::InjectRule as Broker;
use bma_broker::totp::Algorithm;
use bma_resolve::convert;
use bma_types::Code;
use bma_vault::managed::InjectRules;
use bma_vault::managed::inject_rules::{InjectRule as Sealed, TotpAlgorithm};

fn s(text: &str) -> String {
    text.to_owned()
}

/// One rule of every kind, as the vault types it and as the broker must read it.
fn every_kind() -> Vec<(Sealed, Broker)> {
    vec![
        (
            Sealed::Header {
                name: s("Authorization"),
                template: s("Bearer {{api_key}}"),
            },
            Broker::Header {
                name: s("Authorization"),
                template: s("Bearer {{api_key}}"),
            },
        ),
        (
            Sealed::Basic {
                username: s("username"),
                password: s("password"),
            },
            Broker::Basic {
                username: s("username"),
                password: s("password"),
            },
        ),
        (
            Sealed::Query {
                name: s("api_key"),
                template: s("{{api_key}}"),
            },
            Broker::Query {
                name: s("api_key"),
                template: s("{{api_key}}"),
            },
        ),
        (
            Sealed::Path {
                segment: 0,
                template: s("bot{{bot_secret}}"),
            },
            Broker::Path {
                segment: 0,
                template: s("bot{{bot_secret}}"),
            },
        ),
        (
            Sealed::JsonBody {
                pointer: s("/auth/password"),
                template: s("{{password}}"),
            },
            Broker::JsonBody {
                pointer: s("/auth/password"),
                template: s("{{password}}"),
            },
        ),
        (
            Sealed::FormBody {
                name: s("password"),
                template: s("{{password}}"),
            },
            Broker::FormBody {
                name: s("password"),
                template: s("{{password}}"),
            },
        ),
        (
            Sealed::SqlLogin {
                username: s("username"),
                password: s("password"),
                database: s("database"),
            },
            Broker::SqlLogin {
                username: s("username"),
                password: s("password"),
                database: s("database"),
            },
        ),
        (
            Sealed::Sigv4 {
                access_key_id: s("access_key_id"),
                secret_access_key: s("secret_access_key"),
                session_token: None,
                region: s("eu-west-1"),
                service: s("s3"),
            },
            Broker::Sigv4 {
                access_key_id: s("access_key_id"),
                secret_access_key: s("secret_access_key"),
                session_token: None,
                region: s("eu-west-1"),
                service: s("s3"),
            },
        ),
        (
            Sealed::Sigv4 {
                access_key_id: s("access_key_id"),
                secret_access_key: s("secret_access_key"),
                session_token: Some(s("session_token")),
                region: s("eu-west-1"),
                service: s("s3"),
            },
            Broker::Sigv4 {
                access_key_id: s("access_key_id"),
                secret_access_key: s("secret_access_key"),
                session_token: Some(s("session_token")),
                region: s("eu-west-1"),
                service: s("s3"),
            },
        ),
        (
            Sealed::Totp {
                seed: s("otp_seed"),
                into: s("code"),
                digits: 8,
                period: 60,
                algorithm: TotpAlgorithm::Sha512,
            },
            Broker::Totp {
                seed: s("otp_seed"),
                into: s("code"),
                digits: 8,
                period: 60,
                algorithm: Algorithm::Sha512,
            },
        ),
    ]
}

#[test]
fn every_kind_the_vault_writes_is_the_rule_the_broker_reads() {
    let pairs = every_kind();
    let kinds: std::collections::BTreeSet<&str> =
        pairs.iter().map(|(sealed, _)| sealed.kind()).collect();
    assert_eq!(kinds.len(), 9, "a kind has no round trip: {kinds:?}");
    let sealed = InjectRules(pairs.iter().map(|(sealed, _)| sealed.clone()).collect());
    let read = convert::rules(&sealed).unwrap();
    let expected: Vec<Broker> = pairs.into_iter().map(|(_, broker)| broker).collect();
    assert_eq!(read, expected);
    // The vault reads its own text back to the same rules.
    let text = format!("[{}]", sealed.texts().unwrap().join(","));
    assert_eq!(InjectRules::from_text(&text).unwrap(), sealed);
}

#[test]
fn a_rule_the_broker_refuses_does_not_convert() {
    for refused in [
        Sealed::Header {
            name: s("host"),
            template: s("{{api_key}}"),
        },
        Sealed::Header {
            name: s("x-key"),
            template: s("{{api key}}"),
        },
        Sealed::JsonBody {
            pointer: s("no-slash"),
            template: s("{{password}}"),
        },
        Sealed::Totp {
            seed: s("otp_seed"),
            into: s("code"),
            digits: 9,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        },
        Sealed::Sigv4 {
            access_key_id: s("id"),
            secret_access_key: s("key"),
            session_token: None,
            region: s("EU WEST"),
            service: s("s3"),
        },
    ] {
        let rules = InjectRules(vec![refused.clone()]);
        assert_eq!(
            convert::rules(&rules),
            Err(Code::SecretFormatUnsupported),
            "{refused:?}"
        );
    }
}

#[test]
fn the_fixture_rule_lists_read_on_both_sides() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/credential-forms/inject");
    for name in ["api-key-header", "mail", "postgres", "s3", "web-login"] {
        let text = fs::read_to_string(dir.join(format!("{name}.json"))).unwrap();
        let at = text.find("\"inject\"").unwrap();
        let list = &text[text[at..].find('[').unwrap() + at..text.rfind(']').unwrap() + 1];
        let sealed = InjectRules::from_text(list).unwrap();
        let read = convert::rules(&sealed).unwrap();
        assert_eq!(read.len(), sealed.0.len(), "{name}");
    }
}
