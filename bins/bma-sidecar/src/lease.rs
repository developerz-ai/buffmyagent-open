//! The refresh lease every replica shares (plan 104 slice 25, step 7): `locks/<org>/<name>` in
//! the key store, taken by one holder at a time, so a rotating refresh token is spent once.
//!
//! The lease lives [`LEASE_SECS`], longer than a refresh may take, so a holder that crashed frees
//! it by itself. Nothing but the order of refreshes rests on it: a token set is stored by a
//! compare-and-swap with one winner whatever the lease says.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_broker::Refusal;
use bma_exec::oauth::{BoxFuture, LeaseGuard, RefreshLease, TokenKey};
use bma_managed::{Lease, ManagedVault};
use bma_types::Code;

/// How long a lease is held at most, in seconds.
pub const LEASE_SECS: u64 = 90;
/// The pause between two tries while another replica holds the lease.
pub const RETRY: Duration = Duration::from_millis(100);

/// The executor's refresh lease on the managed vault.
pub struct ManagedLease {
    vault: Arc<ManagedVault>,
}

impl ManagedLease {
    /// The lease behind `vault`.
    #[must_use]
    pub fn new(vault: Arc<ManagedVault>) -> Self {
        Self { vault }
    }
}

/// A held lease. Releasing it is a call to the key store, so the drop hands it to the blocking
/// pool when it runs on a runtime thread.
struct Held(Option<Lease>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => {
                    runtime.spawn_blocking(move || drop(lease));
                }
                Err(_) => drop(lease),
            }
        }
    }
}

impl RefreshLease for ManagedLease {
    fn acquire<'a>(
        &'a self,
        key: &'a TokenKey,
        wait: Duration,
    ) -> BoxFuture<'a, Result<LeaseGuard, Refusal>> {
        Box::pin(async move {
            let until = Instant::now() + wait;
            loop {
                let (vault, org, name) = (self.vault.clone(), key.org, key.name.clone());
                let taken = tokio::task::spawn_blocking(move || {
                    vault.acquire_lease(org, &name, LEASE_SECS)
                })
                .await
                .map_err(|_| Refusal::from(Code::SecretSourceUnavailable))?;
                match taken {
                    Ok(lease) => return Ok(LeaseGuard::new(Box::new(Held(Some(lease))))),
                    Err(Code::SecretLocked) if Instant::now() + RETRY < until => {
                        tokio::time::sleep(RETRY).await;
                    }
                    Err(code) => return Err(code.into()),
                }
            }
        })
    }
}
