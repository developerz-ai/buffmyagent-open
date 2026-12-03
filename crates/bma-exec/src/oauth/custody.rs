//! Where upstream token sets are kept, and how a refresh is serialized: two seams and their
//! in-memory forms.
//!
//! - [`TokenVault`]: put a new version (compare-and-set), read the current one, forget. The
//!   sealing stores are not built yet: the managed vault seals a set as an envelope inside the
//!   sidecar (slice 25), the private vault on the helper wrapped to the owner's and the helper's
//!   keys (`105/06`). [`MemoryVault`] holds sets in this process only, for tests and until then.
//! - [`RefreshLease`]: one refresh per connection at a time, because a rotating refresh token can
//!   be spent only once. [`MemoryLease`] is a mutex per key (the helper's form); the sidecar's
//!   replicas take `locks/<org>/<secret>` in the key store bucket (slice 25), shaped the same.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_broker::Refusal;
use bma_types::{Code, ConnectionId, OrgId};

use crate::oauth::token::TokenSet;

/// A boxed future, for the object-safe seams.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One sealed token set: the org, the connection it is bound to, and its `bma://` name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TokenKey {
    /// The org.
    pub org: OrgId,
    /// The connector the tokens were granted for. Another connection never reads them.
    pub connection: ConnectionId,
    /// The `bma://` name answered as `secret_ref`.
    pub name: String,
}

impl TokenKey {
    /// The lease object's path: `locks/<org>/<secret>`.
    #[must_use]
    pub fn lease_path(&self) -> String {
        format!("locks/{}/{}", self.org, self.name)
    }

    /// The reference text the app stores: `bma://<name>`.
    #[must_use]
    pub fn secret_ref(&self) -> String {
        format!("bma://{}", self.name)
    }
}

/// The current version of a token set.
#[derive(Clone, Debug)]
pub struct Current {
    /// From 1, raised by each put.
    pub version: u64,
    /// The set. Its `Debug` prints no token.
    pub set: Arc<TokenSet>,
}

/// Where token sets are sealed. See the module comment.
pub trait TokenVault: Send + Sync {
    /// The current version, or `None`.
    fn current<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<Option<Current>, Refusal>>;

    /// Stores `set` as the next version when the current one is `expected` (`None`: there is
    /// none). Answers the new version.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VERSION_CONFLICT` when another writer got there first.
    fn put<'a>(
        &'a self,
        key: &'a TokenKey,
        expected: Option<u64>,
        set: TokenSet,
    ) -> BoxFuture<'a, Result<u64, Refusal>>;

    /// Destroys every version. Answers whether there was one.
    fn forget<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<bool, Refusal>>;
}

/// Held while refreshing; dropping it releases the lease.
pub struct LeaseGuard(#[allow(dead_code)] Box<dyn Send + Sync>);

impl LeaseGuard {
    /// A guard that releases by dropping `held`.
    #[must_use]
    pub fn new(held: Box<dyn Send + Sync>) -> Self {
        Self(held)
    }
}

/// Serializes refreshes per token set. See the module comment.
pub trait RefreshLease: Send + Sync {
    /// Takes the lease of `key`, waiting at most `wait`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_LOCKED` when another holder kept it past `wait`.
    fn acquire<'a>(
        &'a self,
        key: &'a TokenKey,
        wait: Duration,
    ) -> BoxFuture<'a, Result<LeaseGuard, Refusal>>;
}

/// Token sets in this process's memory. Never written to disk.
#[derive(Default)]
pub struct MemoryVault {
    sets: Mutex<HashMap<TokenKey, Current>>,
}

impl MemoryVault {
    /// An empty vault.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn sets(&self) -> Result<std::sync::MutexGuard<'_, HashMap<TokenKey, Current>>, Refusal> {
        self.sets
            .lock()
            .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))
    }
}

impl TokenVault for MemoryVault {
    fn current<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<Option<Current>, Refusal>> {
        Box::pin(async move { Ok(self.sets()?.get(key).cloned()) })
    }

    fn put<'a>(
        &'a self,
        key: &'a TokenKey,
        expected: Option<u64>,
        set: TokenSet,
    ) -> BoxFuture<'a, Result<u64, Refusal>> {
        Box::pin(async move {
            let mut sets = self.sets()?;
            if sets.get(key).map(|current| current.version) != expected {
                return Err(Code::SecretVersionConflict.into());
            }
            let version = expected.unwrap_or(0) + 1;
            let set = Arc::new(set);
            sets.insert(key.clone(), Current { version, set });
            Ok(version)
        })
    }

    fn forget<'a>(&'a self, key: &'a TokenKey) -> BoxFuture<'a, Result<bool, Refusal>> {
        Box::pin(async move { Ok(self.sets()?.remove(key).is_some()) })
    }
}

type Locks = Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>;

/// A mutex per token set, in this process. An entry lives only while someone holds or waits
/// for it, so the table does not grow with every set ever refreshed.
#[derive(Default)]
pub struct MemoryLease {
    locks: Locks,
}

impl MemoryLease {
    /// No lease held.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many token sets have a holder or a waiter now.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.locks.lock().map_or(0, |locks| locks.len())
    }
}

/// Drops `path`'s entry when nobody but the table refers to it. Every clone is taken under the
/// table's lock, so the count read here cannot race a new waiter.
fn release(locks: &Locks, path: &str) {
    if let Ok(mut locks) = locks.lock()
        && locks
            .get(path)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
    {
        locks.remove(path);
    }
}

/// A held lease: unlocks, then drops the entry if no one waits for it.
struct Held {
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    locks: Locks,
    path: String,
}

impl Drop for Held {
    fn drop(&mut self) {
        // The guard owns a clone of the entry: it goes first, so the count can reach one.
        drop(self.guard.take());
        release(&self.locks, &self.path);
    }
}

impl RefreshLease for MemoryLease {
    fn acquire<'a>(
        &'a self,
        key: &'a TokenKey,
        wait: Duration,
    ) -> BoxFuture<'a, Result<LeaseGuard, Refusal>> {
        Box::pin(async move {
            let path = key.lease_path();
            let lock = {
                let mut locks = self
                    .locks
                    .lock()
                    .map_err(|_| Refusal::from(Code::SecretLocked))?;
                locks.entry(path.clone()).or_default().clone()
            };
            let held = tokio::time::timeout(wait, lock.lock_owned()).await;
            let Ok(guard) = held else {
                release(&self.locks, &path);
                return Err(Refusal::from(Code::SecretLocked));
            };
            Ok(LeaseGuard::new(Box::new(Held {
                guard: Some(guard),
                locks: self.locks.clone(),
                path,
            })))
        })
    }
}

/// What an executor holds for upstream OAuth: the vault and the lease. Replicas that serve the
/// same org share both (slice 25 makes them shared stores).
pub struct OAuthCustody {
    /// Where token sets are sealed.
    pub vault: Arc<dyn TokenVault>,
    /// One refresh per token set at a time.
    pub lease: Arc<dyn RefreshLease>,
}

impl OAuthCustody {
    /// Custody in this process's memory only.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            vault: Arc::new(MemoryVault::new()),
            lease: Arc::new(MemoryLease::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u128) -> TokenKey {
        TokenKey {
            org: OrgId::from_u128(1),
            connection: ConnectionId::from_u128(n),
            name: format!("oauth-{n}"),
        }
    }

    #[tokio::test]
    async fn the_lease_table_shrinks_back_when_nobody_holds_or_waits() {
        let lease = Arc::new(MemoryLease::new());
        let short = Duration::from_millis(20);
        for n in 0..50 {
            drop(lease.acquire(&key(n), short).await.unwrap());
        }
        assert_eq!(lease.entries(), 0, "released leases are not kept");
        // A waiter that gives up leaves only the holder's entry, and that goes with the holder.
        let held = lease.acquire(&key(1), short).await.unwrap();
        let refused = lease.acquire(&key(1), short).await.err().unwrap();
        assert_eq!(refused.code, Code::SecretLocked);
        assert_eq!(lease.entries(), 1);
        // A waiter still queued when the holder lets go keeps the entry, then takes the lease.
        let waiting = {
            let lease = lease.clone();
            tokio::spawn(async move {
                let guard = lease.acquire(&key(1), Duration::from_secs(5)).await;
                guard.map(drop).is_ok()
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert!(waiting.await.unwrap());
        assert_eq!(lease.entries(), 0);
    }
}
