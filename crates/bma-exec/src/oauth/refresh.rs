//! Refresh: before a call when the access token expires within 60 s, once on a 401
//! ([`call`](super::call)), and on the app's request. Serialized per token set by the [`RefreshLease`](super::RefreshLease): the
//! holder re-reads the current version first and calls the provider only if it is still the one
//! that expired; the others wait (at most 10 s) and then use the version the holder wrote. The
//! write is compare-and-set, so a second writer can never replace a newer set.
//!
//! A refresh goes to the token endpoint through the connector's proxy (slice 20): a call's own,
//! or the one the app's `refresh` message names. Never direct unless the person set
//! `fallback_direct`.

use std::time::Duration;

use bma_broker::{ProxyHop, Refusal};
use bma_types::Code;

use crate::executor::Executor;
use crate::oauth::client::{ClientCredential, or_sealed};
use crate::oauth::custody::{Current, OAuthCustody, TokenKey};
use crate::oauth::endpoint::{self, Origin};

/// A token this close to its expiry is refreshed before a call.
pub const EXPIRY_SKEW_SECONDS: u64 = 60;

/// How long a caller waits for another holder's refresh.
pub const LEASE_WAIT: Duration = Duration::from_secs(10);

pub(crate) async fn current(custody: &OAuthCustody, key: &TokenKey) -> Result<Current, Refusal> {
    custody
        .vault
        .current(key)
        .await?
        .ok_or_else(|| Code::SecretNotFound.into())
}

/// Replaces version `stale` with a refreshed set, unless another holder already did. `client`
/// replaces the set's client secret (a rotated one); `None` keeps the sealed one. The token
/// endpoint is posted to through `proxy` when there is one. Answers the set and whether the
/// proxy failed and `fallback_direct` sent the post direct.
///
/// # Errors
///
/// `X_SECRET_LOCKED` when the lease was held past [`LEASE_WAIT`] and nothing new was written,
/// `X_SECRET_EXPIRED` without a refresh token, the token endpoint's refusal
/// (`X_SECRET_REVOKED` for `invalid_grant`), `X_SECRET_VERSION_CONFLICT`.
pub(crate) async fn renew(
    exec: &Executor,
    custody: &OAuthCustody,
    key: &TokenKey,
    stale: u64,
    client: Option<ClientCredential>,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<(Current, bool), Refusal> {
    let guard = match custody.lease.acquire(key, LEASE_WAIT).await {
        Ok(guard) => guard,
        Err(refusal) => {
            let now = current(custody, key).await?;
            return if now.version == stale {
                Err(refusal)
            } else {
                Ok((now, false))
            };
        }
    };
    let held = current(custody, key).await?;
    if held.version != stale {
        return Ok((held, false));
    }
    if held.set.revoked {
        return Err(Code::SecretRevoked.into());
    }
    let set = &held.set;
    let client = or_sealed(client, set.client.as_ref());
    let form = set.refresh_form(client.as_ref())?;
    let auth = client.as_ref().map(|c| (c, set.client_id.as_str()));
    let answer = endpoint::post(exec, &set.token_endpoint, form, auth, proxy).await?;
    let origin = Origin {
        token_endpoint: set.token_endpoint.clone(),
        client_id: set.client_id.clone(),
        resource: set.resource.clone(),
        binding: set.binding,
        revocation_endpoint: set.revocation_endpoint.clone(),
    };
    let granted = match endpoint::granted(&answer) {
        Ok(granted) => granted,
        Err(refusal) => {
            // `invalid_grant`: the refresh token is dead. Kept as revoked, so the next call
            // answers at once instead of posting it again. A lost race here changes nothing: the
            // other writer's set is the newer one.
            if refusal.code == Code::SecretRevoked {
                let _ = custody
                    .vault
                    .put(key, Some(stale), set.revoked_copy())
                    .await;
            }
            return Err(refusal);
        }
    };
    let renewed = granted.into_set(exec.now(), origin, Some(set), client);
    custody.vault.put(key, Some(stale), renewed).await?;
    let written = current(custody, key).await;
    drop(guard);
    Ok((written?, answer.fallback))
}
