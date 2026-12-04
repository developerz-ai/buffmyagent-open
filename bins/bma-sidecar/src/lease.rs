//! The refresh lease every replica shares (plan 104 slice 25, step 7): `locks/<org>/oauth-<id>`
//! in the key store, taken by one holder at a time, so a rotating refresh token is spent once.
//!
//! `<id>` is the token set's slot id of generation 0 ([`crate::custody::slot`]): a hash over the
//! org, the connection and the reference name. Two connections of one org that use the same
//! reference name are two token sets and take two leases; named by the reference name alone,
//! they waited on each other, and a crashed holder blocked the other connection for 90 s.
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

/// The lease name of `key`'s token set, one object-name segment. The `oauth-` prefix keeps it
/// apart from the vault's own leases of the org (`rotate`).
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID` for a reference name that is not one segment.
pub fn lease_name(key: &TokenKey) -> Result<String, Code> {
    Ok(format!("oauth-{}", crate::custody::slot(key, 0)?.secret()))
}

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
                let name = lease_name(key)?;
                let (vault, org) = (self.vault.clone(), key.org);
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

#[cfg(test)]
mod tests {
    use super::*;
    use bma_types::{ConnectionId, OrgId};

    /// Review round 2 (B9): the lease is the token set's, not the reference name's.
    #[test]
    fn two_connections_with_one_reference_name_take_two_leases() {
        let key = |connection: u128, name: &str| TokenKey {
            org: OrgId::from_u128(1),
            connection: ConnectionId::from_u128(connection),
            name: name.to_owned(),
        };
        let first = lease_name(&key(1, "github")).unwrap_or_default();
        assert_eq!(lease_name(&key(1, "github")).unwrap_or_default(), first);
        assert_ne!(lease_name(&key(2, "github")).unwrap_or_default(), first);
        assert_ne!(lease_name(&key(1, "gitlab")).unwrap_or_default(), first);
        // One object-name segment, apart from the vault's own lease of the org.
        assert!(first.starts_with("oauth-") && first.len() == 42);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
        assert_eq!(
            lease_name(&key(1, "a/b")).err(),
            Some(Code::SecretReferenceInvalid)
        );
    }
}
