//! Refresh: before a call when the access token expires within 60 s, once on a 401, and on the
//! app's request. Serialized per token set by the [`RefreshLease`](super::RefreshLease): the
//! holder re-reads the current version first and calls the provider only if it is still the one
//! that expired; the others wait (at most 10 s) and then use the version the holder wrote. The
//! write is compare-and-set, so a second writer can never replace a newer set.
//!
//! A refresh goes to the token endpoint through the connector's proxy (slice 20): a call's own,
//! or the one the app's `refresh` message names. Never direct unless the person set
//! `fallback_direct`.

use std::time::Duration;

use bma_broker::{Injection, ProxyHop, Refusal};
use bma_resolve::{Resolved, SecretControl};
use bma_types::{Code, ItemId};
use bma_vault::managed::SignedGates;

use crate::egress;
use crate::executor::Executor;
use crate::message::ExecRequest;
use crate::oauth::client::{ClientCredential, oauth_item, or_sealed, sealed_exactly};
use crate::oauth::custody::{Current, OAuthCustody, TokenKey};
use crate::oauth::endpoint::{self, Origin};
use crate::oauth::name_of;
use crate::secret::{WireRef, resolve_wire};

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

/// The token set a call uses: refreshed first, through the call's proxy, when it is about to
/// expire. True when that refresh went direct by the person's `fallback_direct`.
async fn for_call(
    exec: &Executor,
    request: &ExecRequest,
    custody: &OAuthCustody,
    key: &TokenKey,
    held: Current,
) -> Result<(Current, bool), Refusal> {
    let now = exec.now();
    if !held.set.expiring(now, EXPIRY_SKEW_SECONDS) {
        return Ok((held, false));
    }
    if held.set.refresh_token.is_none() {
        return if held.set.expiring(now, 0) {
            Err(Code::SecretExpired.into())
        } else {
            Ok((held, false))
        };
    }
    // The proxy's login is resolved only when a refresh goes out.
    let login = egress::login(exec, request).await?;
    let hop = egress::hop(request, login.as_ref())?;
    renew(exec, custody, key, held.version, None, hop.as_ref()).await
}

/// Which custodied token a call used.
pub(crate) struct CallToken {
    /// The custody it came from.
    pub key: TokenKey,
    /// The version it was read at: a 401 refreshes only if that is still current.
    pub version: u64,
    /// The connection's item, carried into the resolved secret.
    pub item: ItemId,
    /// Its current sealed tags, for the gate.
    pub tags: Vec<String>,
    /// The gates sealed with the binding item, for the gate (104/25 step 14).
    pub gates: Option<SignedGates>,
    /// The refresh before the call went direct by the person's `fallback_direct`.
    pub fallback: bool,
}

/// The call's token when the connection's secret is a token set in this executor's custody,
/// else `None` (the sealed item in the request is resolved as usual). The resolved secret is the
/// access token alone, bound to the resource host alone.
///
/// The request must carry the connector's binding item (`connection.secret.item`, in `items`)
/// on every call: the item the set was exchanged under, at that version or a later one (a tag
/// edit writes a new version), with its binding still exactly the resource and token endpoint.
/// Its current tags are the call's, so a tag added since the exchange reaches the gate.
///
/// # Errors
///
/// `X_SECRET_REVOKED` when the row says so or the provider did (`invalid_grant`),
/// `X_SECRET_EXPIRED` past the row's `expires_at`, `X_SECRET_NOT_FOUND` for an `oauth-`
/// reference custody does not hold or a binding item the request does not carry,
/// `X_SECRET_VERSION_CONFLICT` for another binding item, or a version older than the
/// exchange's,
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
    // The binding item first: the row's control fields (revoked, expiry) and the item's
    // current tags come with it.
    let wire = WireRef {
        reference: &spec.reference,
        item: spec.item,
        control: SecretControl {
            revoked: spec.revoked,
            expires_at: spec.expires_at,
        },
        items: &request.items,
    };
    let sealed = resolve_wire(exec, request.org, request.connection.id, &wire).await?;
    oauth_item(&sealed)?;
    let key = TokenKey {
        org: request.org,
        connection: request.connection.id,
        name,
    };
    let held = current(custody, &key).await?;
    if held.set.revoked {
        return Err(Code::SecretRevoked.into());
    }
    // The same item, never an older version than the exchange's. A newer one (a tag edited
    // since) is the same connector's, as long as its binding is still exactly the two hosts.
    let exchanged = held.set.binding;
    if sealed.item_id != exchanged.item || sealed.version < exchanged.version {
        return Err(Code::SecretVersionConflict.into());
    }
    sealed_exactly(&sealed, &[&held.set.resource, &held.set.token_endpoint])?;
    if !held.set.row_agrees(&request.connection.hosts) {
        return Err(Code::SecretBindingMismatch.into());
    }
    let (held, fallback) = for_call(exec, request, custody, &key, held).await?;
    let token = CallToken {
        key,
        version: held.version,
        item: spec.item,
        tags: sealed.tags,
        gates: sealed.signed_gates,
        fallback,
    };
    let resolved = resolved(&held, &token)?;
    Ok(Some((token, resolved)))
}

/// After a 401: the refreshed token, once, through the call's `proxy`, and whether that refresh
/// went direct by the person's `fallback_direct`. `None` when the set has no refresh token.
///
/// # Errors
///
/// As [`renew`].
pub(crate) async fn after_unauthorized(
    exec: &Executor,
    token: &CallToken,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<Option<(Resolved, bool)>, Refusal> {
    let Some(custody) = exec.oauth.as_deref() else {
        return Ok(None);
    };
    let held = current(custody, &token.key).await?;
    if held.version == token.version && held.set.refresh_token.is_none() {
        return Ok(None);
    }
    let (fresh, fallback) = renew(exec, custody, &token.key, token.version, None, proxy).await?;
    Ok(Some((resolved(&fresh, token)?, fallback)))
}

/// The access token as the call's secret. Tags and gates are the binding item's: the token set
/// is sealed by the executor, the binding item by the person.
fn resolved(held: &Current, token: &CallToken) -> Result<Resolved, Refusal> {
    Ok(Resolved {
        secret: held.set.access_secret(),
        binding: held.set.access_binding()?,
        database: None,
        inject: Injection::OauthAccessToken,
        tags: token.tags.clone(),
        hosts: vec![held.set.resource.host().to_string()],
        ports: vec![held.set.resource.port()],
        item_id: token.item,
        version: held.version,
        signed_gates: token.gates.clone(),
        extension_keys_sha256: Vec::new(),
        answered_by: 0,
    })
}
