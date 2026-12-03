//! Sealed items for the resolver tests, made with bma-vault and made-up values only.
// Test code: shared by several test files, each using a part of it.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

pub mod flow;

use std::cell::{Cell, RefCell};
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::Instant;

use bma_broker::SecretBytes;
use bma_resolve::{Clock, SealedItem, Source, VaultKind};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, ExternalRef, ExternalSource, Injection, ItemAddress, ItemBinding, ItemPlain, Random,
    SecretValue, TrustedSigners, UserVaultKey, write_version,
};
use zeroize::Zeroizing;

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const OTHER_ORG: &str = "0192f0c0-1111-7000-8000-000000000009";
pub const USER: &str = "0192f0c0-4444-7000-8000-000000000004";
pub const VALUE: &[u8] = b"not-a-real-token-0001";
pub const TOKEN: &[u8] = b"not-a-real-vendor-token";
pub const FETCHED: &[u8] = b"not-a-real-fetched-value";

/// The person who writes every item in these tests, and the helper's pinned set holding them.
pub static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut Counter(0x33)).unwrap());
pub static WRITERS: LazyLock<TrustedSigners> = LazyLock::new(|| {
    let mut writers = TrustedSigners::new();
    writers.trust(WRITER.public().signing);
    writers
});

pub struct Counter(pub u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        for byte in out {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

pub fn org(text: &str) -> OrgId {
    OrgId::from_str(text).unwrap()
}

pub fn item_id(n: u8) -> ItemId {
    ItemId::from_str(&format!("0192f0c0-7777-7000-8000-0000000000{n:02x}")).unwrap()
}

pub fn helper() -> KeyPair {
    KeyPair::derive(&[0x61; 32]).unwrap()
}

pub fn binding(host: &str) -> ItemBinding {
    ItemBinding {
        hosts: vec![host.into()],
        ports: vec![443],
        allow_private: false,
        database: None,
    }
}

pub fn plain(content: Content, host: &str) -> ItemPlain {
    ItemPlain {
        content,
        binding: binding(host),
        inject: Injection::Bearer,
        tags: vec!["prod".into()],
        created_by: USER.into(),
        created_at: 1_893_456_000,
    }
}

pub fn value(bytes: &[u8]) -> Content {
    Content::Value(SecretValue::new(Zeroizing::new(bytes.to_vec())).unwrap())
}

pub fn external(source: ExternalSource, path: &str, adapter: ItemId) -> Content {
    Content::External(ExternalRef {
        source,
        path: path.into(),
        adapter_item: adapter,
    })
}

/// One private-vault item version, wrapped to `recipient`.
pub fn sealed(
    org_id: &str,
    item: ItemId,
    plain: &ItemPlain,
    recipient: &dyn Decapsulator,
) -> SealedItem {
    sealed_at(org_id, item, 1, plain, recipient)
}

/// [`sealed`] at `version`.
pub fn sealed_at(
    org_id: &str,
    item: ItemId,
    version: u64,
    plain: &ItemPlain,
    recipient: &dyn Decapsulator,
) -> SealedItem {
    let address = ItemAddress {
        org: org(org_id),
        item,
        version,
    };
    let version = write_version(
        &WRITER,
        &address,
        plain,
        &[*recipient.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    SealedItem {
        address,
        signer: version.signer,
        signature: version.signature.clone(),
        vault: VaultKind::Private,
        ciphertext: version.ciphertext,
        wrap: version.wraps[0].clone(),
    }
}

pub struct FakeClock(pub Cell<u64>);

impl Clock for FakeClock {
    fn now(&self) -> u64 {
        self.0.get()
    }
}

/// A vendor source that records each call and answers from a script.
pub struct FakeSource {
    pub endpoints: Vec<(String, u16)>,
    pub calls: RefCell<Vec<(String, Vec<u8>)>>,
    pub answer: Result<&'static [u8], Code>,
}

impl FakeSource {
    pub fn answering(answer: Result<&'static [u8], Code>) -> Self {
        Self {
            endpoints: vec![("my.1password.com".into(), 443)],
            calls: RefCell::new(Vec::new()),
            answer,
        }
    }
}

impl Source for FakeSource {
    fn endpoints(&self) -> Vec<(String, u16)> {
        self.endpoints.clone()
    }

    #[allow(clippy::disallowed_methods)] // A test source reads the token it was handed.
    fn fetch(
        &self,
        path: &str,
        token: &SecretBytes,
        _deadline: Instant,
    ) -> Result<SecretBytes, Code> {
        self.calls
            .borrow_mut()
            .push((path.to_owned(), token.expose().to_vec()));
        self.answer.map(|bytes| SecretBytes::new(bytes.to_vec()))
    }
}
