//! Refresh: before a call when the access token expires within 60 s, once on a 401, and on the
//! app's request. Serialized per token set by the [`RefreshLease`](super::RefreshLease): the
//! holder re-reads the current version first and calls the provider only if it is still the one
//! that expired; the others wait (at most 10 s) and then use the version the holder wrote. The
//! write is compare-and-set, so a second writer can never replace a newer set.

use std::time::Duration;

use bma_broker::{Injection, Refusal};
use bma_resolve::Resolved;
use bma_types::{Code, ItemId};

use crate::executor::Executor;
use crate::message::ExecRequest;
use crate::oauth::client::{ClientCredential, or_sealed};
use crate::oauth::custody::{Current, OAuthCustody, TokenKey};
use crate::oauth::endpoint::{self, Origin};
use crate::oauth::name_of;

/// A token this close to its expiry is refreshed before a call.
pub const EXPIRY_SKEW_SECONDS: u64 = 60;

/// How long a caller waits for another holder's refresh.
pub const LEASE_WAIT: Duration = Duration::from_secs(10);

async fn current(custody: &OAuthCustody, key: &TokenKey) -> Result<Current, Refusal> {
    custody
        .vault
        .current(key)
        .await?
        .ok_or_else(|| Code::SecretNotFound.into())
}

/// Replaces version `stale` with a refreshed set, unless another holder already did. `client`
/// replaces the set's client secret (a rotated one); `None` keeps the sealed one.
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
) -> Result<Current, Refusal> {
    let guard = match custody.lease.acquire(key, LEASE_WAIT).await {
        Ok(guard) => guard,
        Err(refusal) => {
            let now = current(custody, key).await?;
            return if now.version == stale {
                Err(refusal)
            } else {
                Ok(now)
            };
        }
    };
    let held = current(custody, key).await?;
    if held.version != stale {
        return Ok(held);
    }
    if held.set.revoked {
        return Err(Code::SecretRevoked.into());
    }
    let set = &held.set;
    let client = or_sealed(client, set.client.as_ref());
    let form = set.refresh_form(client.as_ref())?;
    let auth = client.as_ref().map(|c| (c, set.client_id.as_str()));
    let answer = endpoint::post(exec, &set.token_endpoint, form, auth).await?;
    let origin = Origin {
        token_endpoint: set.token_endpoint.clone(),
        client_id: set.client_id.clone(),
        resource: set.resource.clone(),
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
    written
}

/// The token set a call uses: refreshed first when it is about to expire.
async fn for_call(
    exec: &Executor,
    custody: &OAuthCustody,
    key: &TokenKey,
    held: Current,
) -> Result<Current, Refusal> {
    let now = exec.now();
    if !held.set.expiring(now, EXPIRY_SKEW_SECONDS) {
        return Ok(held);
    }
    if held.set.refresh_token.is_none() {
        return if held.set.expiring(now, 0) {
            Err(Code::SecretExpired.into())
        } else {
            Ok(held)
        };
    }
    renew(exec, custody, key, held.version, None).await
}

/// Which custodied token a call used.
pub(crate) struct CallToken {
    /// The custody it came from.
    pub key: TokenKey,
    /// The version it was read at: a 401 refreshes only if that is still current.
    pub version: u64,
    /// The connection's item, carried into the resolved secret.
    pub item: ItemId,
}

/// The call's token when the connection's secret is a token set in this executor's custody,
/// else `None` (the sealed item in the request is resolved as usual). The resolved secret is the
/// access token alone, bound to the resource host alone.
///
/// # Errors
///
/// `X_SECRET_REVOKED` when the row says so or the provider did (`invalid_grant`),
/// `X_SECRET_EXPIRED` past the row's `expires_at` (less [`EXPIRY_SKEW_SECONDS`]),
/// `X_SECRET_NOT_FOUND` for an `oauth-` reference custody does not hold,
/// `X_SECRET_BINDING_MISMATCH` when the row's hosts do not agree with the set's sealed hosts
/// (nothing is sent then), and the refresh's refusals.
pub(crate) async fn call_token(
    exec: &Executor,
    request: &ExecRequest,
) -> Result<Option<(CallToken, Resolved)>, Refusal> {
    let (Some(custody), Some(spec)) = (exec.oauth.as_deref(), &request.connection.secret) else {
        return Ok(None);
    };
    let Some(name) = name_of(&spec.reference) else {
        return Ok(None);
    };
    if spec.revoked {
        return Err(Code::SecretRevoked.into());
    }
    let skew = bma_resolve::resolver::EXPIRY_SKEW_SECONDS;
    if spec
        .expires_at
        .is_some_and(|at| exec.now().saturating_add(skew) >= at)
    {
        return Err(Code::SecretExpired.into());
    }
    let key = TokenKey {
        org: request.org,
        connection: request.connection.id,
        name,
    };
    let held = current(custody, &key).await?;
    if held.set.revoked {
        return Err(Code::SecretRevoked.into());
    }
    if !held.set.row_agrees(&request.connection.hosts) {
        return Err(Code::SecretBindingMismatch.into());
    }
    let held = for_call(exec, custody, &key, held).await?;
    let resolved = resolved(&held, spec.item)?;
    let token = CallToken {
        key,
        version: held.version,
        item: spec.item,
    };
    Ok(Some((token, resolved)))
}

/// After a 401: the refreshed token, once. `None` when the set has no refresh token.
///
/// # Errors
///
/// As [`renew`].
pub(crate) async fn after_unauthorized(
    exec: &Executor,
    token: &CallToken,
) -> Result<Option<Resolved>, Refusal> {
    let Some(custody) = exec.oauth.as_deref() else {
        return Ok(None);
    };
    let held = current(custody, &token.key).await?;
    if held.version == token.version && held.set.refresh_token.is_none() {
        return Ok(None);
    }
    let fresh = renew(exec, custody, &token.key, token.version, None).await?;
    Ok(Some(resolved(&fresh, token.item)?))
}

fn resolved(held: &Current, item: ItemId) -> Result<Resolved, Refusal> {
    Ok(Resolved {
        secret: held.set.access_secret(),
        binding: held.set.access_binding()?,
        database: None,
        inject: Injection::OauthAccessToken,
        tags: held.set.tags.clone(),
        item_id: item,
        version: held.version,
        answered_by: 0,
    })
}
