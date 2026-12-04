//! Upstream OAuth custody on the managed vault (plan 104 slice 25, step 7): the executor's
//! `TokenVault` and `RefreshLease` over `bma-managed`. A token set is sealed as an envelope
//! inside the sidecar and kept in the key store; the app holds a reference and never a token.
//!
//! # Which secret a token set is
//!
//! A `TokenKey { org, connection, name }` is the managed secret whose id is the first 128 bits
//! of SHA-256 over `bma-managed/v1/oauth-slot`, the org, the connection, the name and a
//! generation, one per line, with the UUID version (8) and variant bits set. The inputs cannot
//! contain a line break, so two keys never share an id by construction, and a chosen collision
//! with another secret of the org is a second preimage on 122 bits.
//!
//! The generation is why a forgotten set can be authorized again. Forgetting destroys the secret,
//! and a destroyed pointer never moves again: its token set stays dead. The next authorization
//! under the same name uses the next generation, a new secret. The live generation is the first
//! whose pointer is not destroyed, so the tombstones are the counter and no other object is
//! kept. Each replica remembers the generation it found; a replica that has not heard of a
//! forget finds the tombstone and steps past it.
//!
//! # What is sealed
//!
//! The value is `bma-oauth-set/v1`, the binding item's id, its version and the resource URL, one
//! per line, then the executor's own sealed form of the set. The envelope's binding is the
//! resource and token endpoint hosts and ports. `entered_by` is the nil UUID: the sidecar wrote
//! it, no person typed it.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bma_broker::{BoundUrl, Refusal};
use bma_exec::oauth::{BindingItem, BoxFuture, Current, TokenKey, TokenSet, TokenVault};
use bma_managed::{ManagedVault, TokenSeal, TokenSlot};
use bma_types::{Code, ItemId};
use bma_vault::managed::PointerState;
use bma_vault::managed::names::segment;
use bma_vault::{Injection, ItemBinding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The context of a slot id.
pub const SLOT_CTX: &str = "bma-managed/v1/oauth-slot";
/// The first line of a sealed token set.
pub const SET_HEADER: &str = "bma-oauth-set/v1";
/// The most times one name may be forgotten and authorized again.
pub const MAX_GENERATIONS: u32 = 32;
/// `entered_by` of a token set: the sidecar sealed it.
const SIDECAR: &str = "00000000-0000-0000-0000-000000000000";
/// Remembered generations past this are dropped: they are found again by reading.
const REMEMBERED_MAX: usize = 4096;

/// The managed secret that holds generation `generation` of `key`'s token set.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID` for a name that is not one object-name segment.
pub fn slot(key: &TokenKey, generation: u32) -> Result<TokenSlot, Code> {
    segment(&key.name).map_err(|_| Code::SecretReferenceInvalid)?;
    let text = format!(
        "{SLOT_CTX}\n{}\n{}\n{}\n{generation}",
        key.org, key.connection, key.name
    );
    let digest = Sha256::digest(text.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(TokenSlot {
        org: key.org,
        secret: ItemId::from_u128(u128::from_be_bytes(id)),
    })
}

/// The executor's token vault on the managed vault. See the module comment.
pub struct ManagedTokens {
    vault: Arc<ManagedVault>,
    generations: Arc<Mutex<HashMap<TokenKey, u32>>>,
}

impl ManagedTokens {
    /// The token vault behind `vault`.
    #[must_use]
    pub fn new(vault: Arc<ManagedVault>) -> Self {
        Self {
            vault,
            generations: Arc::default(),
        }
    }

    /// Runs `work` on the blocking pool with the generation this replica remembers for `key`.
    async fn blocking<T, F>(&self, key: &TokenKey, work: F) -> Result<T, Refusal>
    where
        T: Send + 'static,
        F: FnOnce(&Slots<'_>) -> Result<T, Code> + Send + 'static,
    {
        let (vault, generations, key) = (self.vault.clone(), self.generations.clone(), key.clone());
        tokio::task::spawn_blocking(move || {
            let slots = Slots {
                vault: &vault,
                generations: &generations,
                key: &key,
            };
            work(&slots)
        })
        .await
        .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))?
        .map_err(Refusal::from)
    }
}

/// One key's slots, on the blocking pool.
struct Slots<'a> {
    vault: &'a ManagedVault,
    generations: &'a Mutex<HashMap<TokenKey, u32>>,
    key: &'a TokenKey,
}

impl Slots<'_> {
    fn remembered(&self) -> u32 {
        let held = self.generations.lock().ok();
        held.and_then(|held| held.get(self.key).copied())
            .unwrap_or(0)
    }

    fn remember(&self, generation: u32) {
        if let Ok(mut held) = self.generations.lock() {
            if held.len() >= REMEMBERED_MAX {
                held.clear();
            }
            held.insert(self.key.clone(), generation);
        }
    }

    /// The first generation from `from` whose pointer is not destroyed.
    fn live_from(&self, from: u32) -> Result<u32, Code> {
        for generation in from..MAX_GENERATIONS {
            let slot = slot(self.key, generation)?;
            let destroyed = self
                .vault
                .active(slot.org, slot.secret)?
                .is_some_and(|pointer| pointer.state == PointerState::Destroyed);
            if !destroyed {
                if generation != from {
                    self.remember(generation);
                }
                return Ok(generation);
            }
        }
        Err(Code::SecretRevoked)
    }

    fn current(&self) -> Result<Option<Current>, Code> {
        let mut generation = self.remembered();
        loop {
            if let Some(held) = self.vault.current_tokens(slot(self.key, generation)?)? {
                let set = unframe(&held.value)?;
                return Ok(Some(Current {
                    version: held.version,
                    set: Arc::new(set),
                }));
            }
            // Nothing there: never stored, or forgotten on another replica since.
            let live = self.live_from(generation)?;
            if live == generation {
                return Ok(None);
            }
            generation = live;
        }
    }

    fn put(&self, expected: Option<u64>, set: &TokenSet) -> Result<u64, Code> {
        let generation = self.remembered();
        match self.put_at(generation, expected, set) {
            // A first version on a forgotten name: the next generation, a new secret.
            Err(Code::SecretRevoked) if expected.is_none() => {
                let live = self.live_from(generation)?;
                self.put_at(live, None, set)
            }
            answered => answered,
        }
    }

    fn put_at(&self, generation: u32, expected: Option<u64>, set: &TokenSet) -> Result<u64, Code> {
        let seal = TokenSeal {
            value: frame(set)?,
            binding: binding(set),
            inject: Injection::OauthAccessToken,
            tags: Vec::new(),
            entered_by: SIDECAR.to_owned(),
        };
        self.vault
            .put_tokens(slot(self.key, generation)?, expected, seal)
    }

    fn forget(&self) -> Result<bool, Code> {
        let generation = self.live_from(self.remembered())?;
        let forgotten = self.vault.forget_tokens(slot(self.key, generation)?)?;
        if forgotten {
            self.remember(generation.saturating_add(1));
        }
        Ok(forgotten)
    }
}

/// The hosts and ports a token set's envelope is bound to: the resource and the token endpoint.
fn binding(set: &TokenSet) -> ItemBinding {
    let urls = [&set.resource, &set.token_endpoint];
    let mut hosts: Vec<String> = urls
        .iter()
        .map(|url| url.host().to_string().to_ascii_lowercase())
        .collect();
    let mut ports: Vec<u16> = urls.iter().map(|url| url.port()).collect();
    hosts.sort();
    hosts.dedup();
    ports.sort_unstable();
    ports.dedup();
    ItemBinding {
        hosts,
        ports,
        allow_private: false,
        database: None,
    }
}

/// The sealed value: the header lines, then the set's own sealed form. Sized up front, so no
/// reallocation leaves a copy of a token in freed memory.
fn frame(set: &TokenSet) -> Result<Zeroizing<Vec<u8>>, Code> {
    let sealed = set.sealed_value().map_err(|refusal| refusal.code)?;
    let head = format!(
        "{SET_HEADER}\n{}\n{}\n{}\n",
        set.binding.item,
        set.binding.version,
        set.resource.as_str()
    );
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + sealed.len()));
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Reads [`frame`] back. Anything else is `X_SECRET_FORMAT_UNSUPPORTED`.
fn unframe(value: &[u8]) -> Result<TokenSet, Code> {
    let refused = Code::SecretFormatUnsupported;
    let mut parts = value.splitn(5, |byte| *byte == b'\n');
    let mut line = || {
        parts
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .ok_or(refused)
    };
    if line()? != SET_HEADER {
        return Err(refused);
    }
    let item = ItemId::from_str(line()?).map_err(|_| refused)?;
    let version = line()?.parse().map_err(|_| refused)?;
    let resource = BoundUrl::parse(line()?).map_err(|_| refused)?;
    let sealed = parts.next().ok_or(refused)?;
    TokenSet::from_sealed_value(sealed, resource, BindingItem { item, version })
        .map_err(|refusal| refusal.code)
}

impl TokenVault for ManagedTokens {
    fn current<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<Option<Current>, Refusal>> {
        Box::pin(self.blocking(key, |slots| slots.current()))
    }

    fn put<'a>(
        &'a self,
        key: &'a TokenKey,
        expected: Option<u64>,
        set: TokenSet,
    ) -> BoxFuture<'a, Result<u64, Refusal>> {
        Box::pin(self.blocking(key, move |slots| slots.put(expected, &set)))
    }

    fn forget<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<bool, Refusal>> {
        Box::pin(self.blocking(key, |slots| slots.forget()))
    }
}
