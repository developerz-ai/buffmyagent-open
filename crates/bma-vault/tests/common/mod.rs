//! Shared by the vault tests: a scripted random source, hex, and sample plaintexts with made-up
//! values only.
// Test code: clippy.toml allows these in tests, but the wasm32 test build does not see this
// module as test code.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

pub mod fixed;

use std::str::FromStr;

use bma_types::{BasicKey, Code, ItemId, OrgId};
use bma_vault::{
    Content, ExternalRef, ExternalSource, Injection, ItemAddress, ItemBinding, ItemPlain, Random,
    SecretValue,
};
use zeroize::Zeroizing;

/// Replays a fixed byte stream, then refuses: a vector that draws more than it lists fails.
pub struct Scripted(pub Vec<u8>);

impl Random for Scripted {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        if self.0.len() < out.len() {
            return Err(Code::SecretSourceUnavailable);
        }
        let rest = self.0.split_off(out.len());
        out.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

/// A deterministic stream: byte i is `seed + i` (wrapping).
pub fn stream(seed: u8, len: usize) -> Scripted {
    Scripted((0..len).map(|i| seed.wrapping_add(i as u8)).collect())
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bma_vault::format::hex(bytes)
}

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const OTHER_ORG: &str = "0192f0c0-1111-7000-8000-000000000009";
pub const ITEM: &str = "0192f0c0-7777-7000-8000-000000000007";
pub const OTHER_ITEM: &str = "0192f0c0-7777-7000-8000-000000000008";
pub const ADAPTER: &str = "0192f0c0-8888-7000-8000-000000000008";
pub const USER: &str = "0192f0c0-4444-7000-8000-000000000004";
/// A made-up value. Never a real credential.
pub const VALUE: &[u8] = b"not-a-real-token-0001";

pub fn address(org: &str, item: &str, version: u64) -> ItemAddress {
    ItemAddress {
        org: OrgId::from_str(org).unwrap(),
        item: ItemId::from_str(item).unwrap(),
        version,
    }
}

pub fn value_plain(value: &[u8]) -> ItemPlain {
    ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Header {
            name: "x-api-key".into(),
            prefix: String::new(),
        },
        tags: vec!["prod".into(), "billing-api".into()],
        created_by: USER.into(),
        created_at: 1_893_456_000,
    }
}

pub fn external_plain() -> ItemPlain {
    ItemPlain {
        content: Content::External(ExternalRef {
            source: ExternalSource::Op,
            path: "agents/example-api/credential".into(),
            adapter_item: ItemId::from_str(ADAPTER).unwrap(),
        }),
        binding: ItemBinding {
            hosts: vec!["db.example.com".into()],
            ports: vec![5432],
            allow_private: false,
            database: Some("app".into()),
        },
        inject: Injection::SqlPassword,
        tags: vec![],
        created_by: USER.into(),
        created_at: 1_893_456_000,
    }
}

/// A Basic login whose user name is the key: the value is the pair as it is sent.
pub fn pair_plain(pair: &str, key: BasicKey) -> ItemPlain {
    let mut plain = value_plain(pair.as_bytes());
    plain.inject = Injection::BasicPair { key };
    plain
}

pub fn value_of(plain: &ItemPlain) -> &[u8] {
    match &plain.content {
        Content::Value(value) => value.expose(),
        _ => panic!("not a value item"),
    }
}
