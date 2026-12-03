//! The resolver: a reference in, the secret and its sealed binding out.
//!
//! Order, for each reference tried: the request's control fields (revoked, expiry) before any
//! decryption; the sealed item; its key from the [`Keyring`]; the item opened; the sealed binding
//! compared with the connection row's hosts; then the value, or the vendor [`Source`] with the
//! adapter token resolved by this same flow (depth 2). The binding returned is the sealed one,
//! the only binding the executors enforce.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Instant;

use bma_types::{Code, ConnectionId, ItemId, OrgId};
use bma_vault::{
    Content, ExternalRef, ExternalSource, Injection, ItemBinding, ItemPlain, SecretValue, open_item,
};

use crate::cache::{Cache, CacheKey, Clock};
use crate::keyring::{Keyring, SealedItem};
use crate::reference::Reference;

/// How far an executor's clock may be behind: a secret this close to its expiry is expired.
pub const EXPIRY_SKEW_SECONDS: u64 = 60;

/// A vendor's secret manager (slice 104/08): reads one value with the adapter token.
pub trait Source {
    /// Every host and port this source sends the adapter token to. `fetch` dials nothing else.
    /// The adapter item's sealed binding must admit each of them, or the token is not handed
    /// over; a source that names none gets nothing.
    fn endpoints(&self) -> Vec<(String, u16)>;

    /// The value at `path` (the reference's path, from the sealed item).
    ///
    /// # Errors
    ///
    /// `X_SECRET_NOT_FOUND`, or `X_SECRET_SOURCE_UNAVAILABLE` for anything that may pass: the
    /// only refusal a fallback is tried on.
    fn fetch(
        &self,
        path: &str,
        token: &SecretValue,
        deadline: Instant,
    ) -> Result<SecretValue, Code>;
}

/// A reference with the item that backs it. The connection row's own reference text is display
/// metadata; the sealed item is what counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRef {
    /// The parsed reference.
    pub reference: Reference,
    /// The sealed item behind it.
    pub item: ItemId,
}

/// The control fields of `ExecRequest.connection.secret`, checked again here because the
/// executor is the last line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecretControl {
    /// Revoked by a person.
    pub revoked: bool,
    /// Unix seconds, when the secret expires.
    pub expires_at: Option<u64>,
}

/// What one call resolves.
pub struct ResolveInput<'a> {
    /// The org of the call. Every item must belong to it.
    pub org: OrgId,
    /// The connection, for the caller's logs.
    pub connection_id: ConnectionId,
    /// The connection's reference.
    pub reference: &'a SecretRef,
    /// Tried in order, only when the one before answered `X_SECRET_SOURCE_UNAVAILABLE`.
    pub fallback: &'a [SecretRef],
    /// Revoked and expiry.
    pub control: SecretControl,
    /// The hosts the connection row names, if any. Compared with the sealed binding.
    pub row_hosts: &'a [String],
    /// Every sealed item the request carries, one version of each.
    pub items: &'a [SealedItem],
    /// The version the app holds as current for each item it names: the connection's, its
    /// fallbacks' and the adapters'. Another sealed version is refused, so a version from before
    /// a rotation is not replayed. (Rollback against the app itself needs the helper's own
    /// record of the highest version seen, slice 105.)
    pub current: &'a [(ItemId, u64)],
    /// When a vendor source must have answered.
    pub deadline: Instant,
}

/// A resolved secret. `Debug` leaves out the value.
pub struct Resolved {
    /// The value, for the injector only.
    pub secret: SecretValue,
    /// The sealed binding: the only one the executors enforce.
    pub binding: ItemBinding,
    /// The sealed injection.
    pub inject: Injection,
    /// The sealed tags.
    pub tags: Vec<String>,
    /// The item that answered.
    pub item_id: ItemId,
    /// Its version.
    pub version: u64,
    /// Which reference answered: 0 the connection's, 1 and up its fallbacks in order.
    pub answered_by: usize,
}

impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolved")
            .field("secret", &"[redacted]")
            .field("binding", &self.binding)
            .field("inject", &self.inject)
            .field("item_id", &self.item_id)
            .field("version", &self.version)
            .field("answered_by", &self.answered_by)
            .finish_non_exhaustive()
    }
}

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
    /// `X_SECRET_FORMAT_UNSUPPORTED`, `X_SECRET_SOURCE_UNAVAILABLE`.
    pub fn resolve(&self, input: &ResolveInput<'_>, cache: &mut Cache) -> Result<Resolved, Code> {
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

    fn open(&self, input: &ResolveInput<'_>, item: ItemId) -> Result<(ItemPlain, CacheKey), Code> {
        let mut found = input
            .items
            .iter()
            .filter(|sealed| sealed.address.org == input.org && sealed.address.item == item);
        let sealed = found.next().ok_or(Code::SecretNotFound)?;
        // Two versions of one item: which one is used must not depend on the cloud's order.
        if found.next().is_some() {
            return Err(Code::SecretVersionConflict);
        }
        let current = input
            .current
            .iter()
            .find(|(id, _)| *id == item)
            .map(|(_, version)| *version);
        if current.is_some_and(|current| current != sealed.address.version) {
            return Err(Code::SecretVersionConflict);
        }
        let key = self.keyring.item_key(sealed)?;
        let plain = open_item(&sealed.address, &sealed.ciphertext, &key)?;
        Ok((plain, CacheKey::of(sealed)))
    }

    fn one(
        &self,
        input: &ResolveInput<'_>,
        reference: &SecretRef,
        cache: &mut Cache,
        now: u64,
        depth: usize,
    ) -> Result<Resolved, Code> {
        let (plain, key) = self.open(input, reference.item)?;
        if depth == 0 && !row_agrees(input.row_hosts, &plain.binding) {
            return Err(Code::SecretBindingMismatch);
        }
        let secret = match (&reference.reference, plain.content) {
            (Reference::Bma { .. }, Content::Value(value)) => value,
            (Reference::Op { .. }, Content::External(external))
                if external.source == ExternalSource::Op =>
            {
                self.external(input, &external, &key, cache, now, depth)?
            }
            (Reference::Bw { .. }, Content::External(external))
                if external.source == ExternalSource::Bw =>
            {
                self.external(input, &external, &key, cache, now, depth)?
            }
            _ => return Err(Code::SecretReferenceInvalid),
        };
        Ok(Resolved {
            secret,
            binding: plain.binding,
            inject: plain.inject,
            tags: plain.tags,
            item_id: key.address.item,
            version: key.address.version,
            answered_by: 0,
        })
    }

    fn external(
        &self,
        input: &ResolveInput<'_>,
        external: &ExternalRef,
        key: &CacheKey,
        cache: &mut Cache,
        now: u64,
        depth: usize,
    ) -> Result<SecretValue, Code> {
        if let Some(value) = cache.get(key, now) {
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
        // The token goes only where its own sealed binding allows: an adapter item is a value we
        // hold like any other, and any value item of the org could be named as one.
        let endpoints = source.endpoints();
        let allowed = !endpoints.is_empty()
            && endpoints.iter().all(|(host, port)| {
                admits(&token.binding, host) && token.binding.ports.contains(port)
            });
        if !allowed {
            return Err(Code::SecretBindingMismatch);
        }
        let value = source.fetch(&external.path, &token.secret, input.deadline)?;
        let copy = SecretValue::new(zeroize::Zeroizing::new(value.expose().to_vec()))?;
        cache.put(key.clone(), copy, now);
        Ok(value)
    }
}

/// True when a sealed host pattern admits `host`: the same host, or `*.` and exactly one more
/// left-most label (slice 104/03's rule; the broker's matcher replaces this once it lands).
fn admits(binding: &ItemBinding, host: &str) -> bool {
    binding
        .hosts
        .iter()
        .any(|pattern| match pattern.strip_prefix("*.") {
            Some(parent) => host
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
            None => pattern == host,
        })
}

/// True when the row names no host, or exactly the sealed hosts (as sets).
fn row_agrees(row: &[String], sealed: &ItemBinding) -> bool {
    row.is_empty()
        || row.iter().collect::<BTreeSet<_>>() == sealed.hosts.iter().collect::<BTreeSet<_>>()
}
