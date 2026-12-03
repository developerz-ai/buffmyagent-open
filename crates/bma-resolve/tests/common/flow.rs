//! The call and the executor the flow tests share.

use std::cell::Cell;
use std::time::{Duration, Instant};

use bma_resolve::{
    Cache, Keyring, ResolveInput, Resolved, Resolver, SealedItem, SecretControl, SecretRef, Source,
};
use bma_types::{Code, ConnectionId, ItemId};
use bma_vault::hpke::KeyPair;

use super::*;

pub fn bma(item: ItemId) -> SecretRef {
    SecretRef {
        reference: "bma://example-api".parse().unwrap(),
        item,
    }
}

pub fn op(item: ItemId) -> SecretRef {
    SecretRef {
        reference: "op://agents/example/credential".parse().unwrap(),
        item,
    }
}

pub fn input<'a>(
    reference: &'a SecretRef,
    fallback: &'a [SecretRef],
    row: &'a [String],
    items: &'a [SealedItem],
) -> ResolveInput<'a> {
    ResolveInput {
        org: org(ORG),
        connection_id: ConnectionId::from_u128(3),
        reference,
        fallback,
        control: SecretControl::default(),
        row_hosts: row,
        items,
        // Every item at its sealed version, as the app sends it. Leaked: test lifetime only.
        current: Box::leak(
            items
                .iter()
                .map(|item| (item.address.item, item.address.version))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ),
        deadline: Instant::now() + Duration::from_secs(10),
    }
}

pub struct World {
    pub helper: KeyPair,
    pub clock: FakeClock,
    pub op: FakeSource,
}

impl World {
    pub fn new(answer: Result<&'static [u8], Code>) -> Self {
        Self {
            helper: helper(),
            clock: FakeClock(Cell::new(1_900_000_000)),
            op: FakeSource::answering(answer),
        }
    }

    pub fn resolve(
        &self,
        keyring: &dyn Keyring,
        input: &ResolveInput<'_>,
    ) -> Result<Resolved, Code> {
        let resolver = Resolver {
            keyring,
            op: Some(&self.op as &dyn Source),
            bw: None,
            clock: &self.clock,
        };
        resolver.resolve(input, &mut Cache::new())
    }
}
