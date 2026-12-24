//! The resolver: a reference in, the secret and its sealed binding out.
//!
//! Order, for each reference tried: the request's control fields (revoked, expiry) before any
//! decryption; the sealed item, opened by the [`Keyring`]; the sealed binding
//! compared with the connection row's hosts; then the value, or the vendor [`Source`] with the
//! adapter token resolved by this same flow (depth 2). The binding returned is the sealed one,
//! the only binding the executors enforce.

use std::collections::BTreeSet;

#[cfg(not(target_arch = "wasm32"))]
use bma_broker::BoundUrl;
use bma_broker::SecretBytes;
use bma_types::{Code, ItemId};
use bma_vault::{Content, ExternalRef, ExternalSource, ItemBinding};

use crate::cache::{Cache, CacheKey, Clock};
use crate::convert;
use crate::input::{ResolveInput, Resolved, SecretRef, Source};
use crate::keyring::{Keyring, Opened, SealedItem};
use crate::reference::Reference;

/// How far an executor's clock may be behind: a secret this close to its expiry is expired.
pub const EXPIRY_SKEW_SECONDS: u64 = 60;

/// The executor's resolver: its keyring, the vendor sources it has, its cache and clock.
pub struct Resolver<'a> {
    /// The keyring.
    pub keyring: &'a dyn Keyring,
    /// 1Password, when this executor has it.
    pub op: Option<&'a dyn Source>,
    /// Bitwarden, when this executor has it.
    pub bw: Option<&'a dyn Source>,
    /// The clock, in Unix seconds.
    pub clock: &'a dyn Clock,
}

impl Resolver<'_> {
    /// Resolves the connection's reference, then its fallbacks in order on
    /// `X_SECRET_SOURCE_UNAVAILABLE` only.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REVOKED`, `X_SECRET_EXPIRED`, `X_SECRET_NOT_FOUND`, `X_SECRET_BINDING_MISMATCH`,
    /// `X_SECRET_REFERENCE_INVALID`, `X_HELPER_REQUIRED`, `X_SECRET_DECRYPT_FAILED`,
    /// `X_SECRET_FORMAT_UNSUPPORTED`, `X_SECRET_SOURCE_UNAVAILABLE`, `X_SECRET_VERSION_CONFLICT`,
    /// and the broker's refusal of a sealed binding or injection.
    ///
    /// `cache` is locked only to look a value up and to store one, never across a vendor fetch.
    pub fn resolve(&self, input: &ResolveInput<'_>, cache: &Cache) -> Result<Resolved, Code> {
        let now = self.clock.now();
        if input.control.revoked {
            return Err(Code::SecretRevoked);
        }
        if input
            .control
            .expires_at
            .is_some_and(|at| now.saturating_add(EXPIRY_SKEW_SECONDS) >= at)
        {
            return Err(Code::SecretExpired);
        }
        let mut last = Code::SecretSourceUnavailable;
        for (index, reference) in std::iter::once(input.reference)
            .chain(input.fallback)
            .enumerate()
        {
            match self.one(input, reference, cache, now, 0) {
                Ok(mut resolved) => {
                    resolved.answered_by = index;
                    return Ok(resolved);
                }
                Err(Code::SecretSourceUnavailable) => last = Code::SecretSourceUnavailable,
                Err(code) => return Err(code),
            }
        }
        Err(last)
    }

    /// The one sealed version of `item`, and it is the one the app holds current. No decryption.
    fn sealed<'i>(input: &'i ResolveInput<'_>, item: ItemId) -> Result<&'i SealedItem, Code> {
        let mut found = input
            .items
            .iter()
            .filter(|sealed| sealed.address.org == input.org && sealed.address.item == item);
        let sealed = found.next().ok_or(Code::SecretNotFound)?;
        // Two versions of one item: which one is used must not depend on the cloud's order.
        if found.next().is_some() {
            return Err(Code::SecretVersionConflict);
        }
        // Exactly one current version for every item opened, and it is the sealed one.
        let mut current = input.current.iter().filter(|(id, _)| *id == item);
        let (Some((_, version)), None) = (current.next(), current.next()) else {
            return Err(Code::SecretVersionConflict);
        };
        if *version != sealed.address.version {
            return Err(Code::SecretVersionConflict);
        }
        Ok(sealed)
    }

    fn open(&self, input: &ResolveInput<'_>, item: ItemId) -> Result<(Opened, CacheKey), Code> {
        let sealed = Self::sealed(input, item)?;
        Ok((self.keyring.open(sealed)?, CacheKey::of(sealed)))
    }

    fn one(
        &self,
        input: &ResolveInput<'_>,
        reference: &SecretRef,
        cache: &Cache,
        now: u64,
        depth: usize,
    ) -> Result<Resolved, Code> {
        let (opened, key) = self.open(input, reference.item)?;
        let plain = opened.plain;
        if depth == 0 && !row_agrees(input.row_hosts, &plain.binding) {
            return Err(Code::SecretBindingMismatch);
        }
        let binding = convert::binding(&plain.binding)?;
        let inject = convert::injection(&plain.inject)?;
        let mut form = None;
        let mut adapter = None;
        let secret = match (&reference.reference, plain.content) {
            // A sealed form: its values go to the plan, never through `secret`.
            (Reference::Bma { .. }, Content::Fields(fields)) => {
                form = Some(convert::form(fields)?);
                SecretBytes::new(Vec::new())
            }
            // Moved into the broker's locked buffer without a copy.
            (Reference::Bma { .. }, Content::Value(value)) => {
                SecretBytes::new(std::mem::take(&mut *value.into_bytes()))
            }
            (Reference::Op { .. }, Content::External(external))
                if external.source == ExternalSource::Op =>
            {
                adapter = Some(Self::sealed(input, external.adapter_item)?.address);
                self.external(input, &external, &key, cache, now, depth)?
            }
            (Reference::Bw { .. }, Content::External(external))
                if external.source == ExternalSource::Bw =>
            {
                adapter = Some(Self::sealed(input, external.adapter_item)?.address);
                self.external(input, &external, &key, cache, now, depth)?
            }
            _ => return Err(Code::SecretReferenceInvalid),
        };
        Ok(Resolved {
            secret,
            binding,
            database: plain.binding.database,
            inject,
            tags: plain.tags,
            hosts: plain.binding.hosts,
            ports: plain.binding.ports,
            item_id: key.address.item,
            version: key.address.version,
            signed_gates: opened.signed_gates,
            extension_keys_sha256: opened.extension_keys_sha256,
            answered_by: 0,
            form,
            adapter: adapter.map(|address| (address.item, address.version)),
            sign_in: None,
        })
    }

    /// The browser build has no vendor source: an external value is unavailable there.
    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::unused_self)]
    fn external(
        &self,
        _input: &ResolveInput<'_>,
        _external: &ExternalRef,
        _key: &CacheKey,
        _cache: &Cache,
        _now: u64,
        _depth: usize,
    ) -> Result<SecretBytes, Code> {
        Err(Code::SecretSourceUnavailable)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn external(
        &self,
        input: &ResolveInput<'_>,
        external: &ExternalRef,
        key: &CacheKey,
        cache: &Cache,
        now: u64,
        depth: usize,
    ) -> Result<SecretBytes, Code> {
        // The adapter as the app holds it now is part of the key: a hit needs the same adapter
        // version and ciphertext, checked before the cache is read. A withdrawn or rotated
        // adapter misses (or refuses), and `secret.evict` of either item drops the entry.
        let adapter_item = Self::sealed(input, external.adapter_item)?;
        let key = key.clone().with_adapter(adapter_item);
        // Read before the fetch: an evict while it runs keeps its answer out of the cache.
        let stamp = cache.stamp(&key);
        if let Some(value) = cache.get(&key, now) {
            return Ok(value);
        }
        // The sealed path, not the row's copy, is what is fetched: it must keep the grammar.
        let scheme = match external.source {
            ExternalSource::Op => "op://",
            ExternalSource::Bw => "bw://",
        };
        format!("{scheme}{}", external.path).parse::<Reference>()?;
        let source = match external.source {
            ExternalSource::Op => self.op,
            ExternalSource::Bw => self.bw,
        }
        .ok_or(Code::SecretSourceUnavailable)?;
        // The adapter token is itself a value we hold, opened by this same flow.
        let adapter = SecretRef {
            reference: Reference::Bma {
                name: String::from("adapter"),
            },
            item: external.adapter_item,
        };
        // The adapter is opened with a `bma` reference, so it must be a value: an external
        // adapter is refused there, which bounds the depth at two.
        let token = self.one(input, &adapter, cache, now, depth + 1)?;
        // An adapter token is one value: a sealed form has none to hand to a vendor CLI.
        if token.form.is_some() {
            return Err(Code::SecretReferenceInvalid);
        }
        // The token goes only where its own sealed binding allows: an adapter item is a value we
        // hold like any other, and any value item of the org could be named as one.
        let endpoints = source.endpoints();
        let allowed = !endpoints.is_empty()
            && endpoints.iter().all(|(host, port)| {
                BoundUrl::parse(&format!("https://{host}:{port}/"))
                    .is_ok_and(|url| token.binding.admits(&url))
            });
        if !allowed {
            return Err(Code::SecretBindingMismatch);
        }
        let value = source.fetch(&external.path, &token.secret, input.deadline)?;
        cache.put_unless_evicted(key, &value, now, stamp);
        Ok(value)
    }
}

/// True when the row names no host, or exactly the sealed hosts (as sets).
fn row_agrees(row: &[String], sealed: &ItemBinding) -> bool {
    row.is_empty()
        || row.iter().collect::<BTreeSet<_>>() == sealed.hosts.iter().collect::<BTreeSet<_>>()
}
