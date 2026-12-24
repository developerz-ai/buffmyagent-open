//! The managed vault's service logic (plan 104 slice 25): what the sidecar does with the formats
//! of `bma_vault::managed` and the key service of `bma-keysvc`.
//!
//! The promise this crate keeps: once a value is sealed, the app can use it only toward its bound
//! hosts, can never read it, and can never roll a secret back to a retired version. The key
//! store, which only the sidecar and 112's keeper job write, is the one authority on which
//! version is active; the app's database is a follower.
//!
//! | Module | Holds |
//! |---|---|
//! | [`seal`](ManagedVault::seal) | An entry, or a plaintext the sidecar built, becomes an envelope and a candidate key |
//! | [`activate`](ManagedVault::activate) | The pointer's compare-and-swap, and the keys it retires |
//! | [`abandon`](ManagedVault::abandon) | A candidate that will never activate, atomically against `activate` |
//! | [`open`](bma_resolve::ManagedKeys) | The use path: pointer, org key, data key, envelope |
//! | [`destroy`](ManagedVault::destroy), [`sweep`](ManagedVault::sweep) | Tombstones, and what nothing names any more: one org for the keeper, every org by one replica per turn ([`sweep_in_turn`](ManagedVault::sweep_in_turn)) |
//! | [`rotate_org`](ManagedVault::rotate_org) | A new org key, every data key re-wrapped, crash-safe |
//! | [`regate`](ManagedVault::regate), [`release`](ManagedVault::release) | Signed gate changes, release to a listed extension key |
//! | [`display`](ManagedVault::display), [`open_for_test`](ManagedVault::open_for_test) | A sealed form's display text (the last 4 characters of a `token`), and the test call's candidate (104/27) |
//! | [`consume_once`](ManagedVault::consume_once), [`acquire_lease`](ManagedVault::acquire_lease), [`put_tokens`](ManagedVault::put_tokens) | The stores every replica shares |
//! | [`names`] | The key store objects this crate adds |
//!
//! # No route to a value
//!
//! No function here returns a secret value to its caller, except four, and none of them gives
//! it to the app: [`bma_resolve::ManagedKeys::open_managed`] and
//! [`ManagedVault::open_for_test`] (to the resolver, in this process, for one call),
//! [`ManagedVault::current_tokens`] (to the OAuth refresh, in this process) and
//! [`ManagedVault::release`] (as HPKE ciphertext only a listed extension device opens).
//! [`ManagedVault::display`] answers the last 4 characters of a `token` field of 20 or more, and
//! nothing else of any value. Every other answer is ciphertext, an id, a digest or a count. There is no debug or break-glass
//! variant, no `Debug` or error prints a value, and nothing here logs.
//!
//! # Blocking
//!
//! Every operation blocks on the key service. Call them from the blocking pool
//! (`tokio::task::spawn_blocking`), never from an async worker thread.

mod abandon;
mod activate;
mod candidate;
mod destroy;
mod display;
mod dk_object;
mod entry_keys;
mod form_rules;
mod gate_classes;
mod lease;
mod limiter;
mod limits;
mod metrics;
pub mod names;
mod once;
mod open;
mod orgkey;
mod orgkey_object;
mod pointers;
mod regate;
mod release;
mod rotate;
mod seal;
mod seal_form;
mod store;
mod sweep;
mod sweep_keys;
#[cfg(feature = "testing")]
pub mod testing;
mod tokens;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use bma_keysvc::{Clock, KeyService};
use bma_types::Code;
use bma_vault::Random;

pub use abandon::Abandoned;
pub use activate::{ActivateRequest, ActivePointer};
pub use destroy::{OrgBudget, OrgDestroyed};
pub use entry_keys::{EntryKeys, provision_entry_key};
pub use form_rules::UNUSABLE_RULES;
pub use gate_classes::{Refused, UNREACHABLE_CLASS, class_can_match};
pub use lease::Lease;
pub use limits::{InvalidLimits, Limits};
pub use metrics::MetricsSnapshot;
pub use names::OnceKind;
pub use regate::{GateSignature, RegateRequest};
pub use release::{RELEASE_CTX, ReleaseRequest, release_info};
pub use rotate::RotateReport;
pub use seal::{SealForm, SealRequest, Sealed};
pub use seal_form::CarryOnto;
pub use sweep::SweepReport;
pub use tokens::{CurrentTokens, TokenSeal, TokenSlot};

/// The managed vault of one sidecar replica. Replicas share nothing but the key service: each
/// has its own caches, and none of them is what security rests on.
pub struct ManagedVault {
    store: store::Store,
    clock: Clock,
    random: Mutex<Box<dyn Random + Send>>,
    limits: Limits,
    entry: entry_keys::EntryKeyring,
    orgs: orgkey::OrgKeyCache,
    pointers: pointers::PointerCache,
    limiter: limiter::UnwrapLimiter,
    metrics: metrics::Metrics,
    /// Where the sweep goes on, per prefix, when its last run stopped at its page budget.
    sweep_cursors: Mutex<HashMap<String, String>>,
    /// What the sweep read of each pointer, by the generation it was listed at.
    sweep_pointers: sweep_keys::Remembered,
}

impl ManagedVault {
    /// A vault over the key service. Nothing is read until the first operation.
    ///
    /// # Errors
    ///
    /// [`InvalidLimits`] for limits that break a relation the vault's fences rest on.
    pub fn new(
        keys: Arc<dyn KeyService>,
        clock: Clock,
        random: Box<dyn Random + Send>,
        entry_keys: EntryKeys,
        limits: Limits,
    ) -> Result<Self, InvalidLimits> {
        limits.validate()?;
        Ok(Self {
            store: store::Store(keys),
            clock,
            random: Mutex::new(random),
            limits,
            entry: entry_keys::EntryKeyring::new(entry_keys),
            orgs: orgkey::OrgKeyCache::default(),
            pointers: pointers::PointerCache::default(),
            limiter: limiter::UnwrapLimiter::default(),
            metrics: metrics::Metrics::default(),
            sweep_cursors: Mutex::default(),
            sweep_pointers: Mutex::default(),
        })
    }

    /// The counters, for the sidecar's `/metrics`.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            org_keys_in_memory: self.org_keys_in_memory(),
            data_keys_in_memory: self.data_keys_in_memory(),
            ..self.metrics.snapshot()
        }
    }

    /// Drops every org key and data key past its 5 minutes from memory (step 2). Each use of a
    /// key does the same for what it touches; the sidecar calls this on its sweep tick, so a key
    /// used once does not stay in memory until the process ends.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` if a cache cannot be locked.
    pub fn forget_expired_keys(&self) -> Result<(), Code> {
        self.forget_expired_org_keys()?;
        self.forget_expired_data_keys()
    }

    /// Whether the key service answers for this identity, for `/readyz`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE` when the root key or the bucket does not answer, or refuses
    /// this identity.
    pub fn ready(&self) -> Result<(), Code> {
        self.store.0.ready().map_err(|error| error.code())
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn random<T>(&self, draw: impl FnOnce(&mut dyn Random) -> Result<T, Code>) -> Result<T, Code> {
        draw(&mut **locked(&self.random)?)
    }
}

/// A lock, or `X_SECRET_SOURCE_UNAVAILABLE` if a thread panicked while it held it: the vault then
/// refuses instead of reading a state it cannot trust.
fn locked<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Code> {
    mutex.lock().map_err(|_| Code::SecretSourceUnavailable)
}
