//! The token a call uses (`mcp_http`, step 4): the connector's binding item, checked against the
//! set, and the set's access token, refreshed when it expires within 60 s and once on a 401.
//! When the binding item carries signed gates, the refresh a call needs waits for the call's
//! gate and its spent approval ([`after_gate`]): a refused call posts nothing (review round 4,
//! finding 4).

use bma_broker::{Injection, ProxyHop, Refusal};
use bma_resolve::{Resolved, SecretControl, SignIn};
use bma_types::{Code, ItemId};
use bma_vault::managed::SignedGates;

use crate::egress;
use crate::executor::Executor;
use crate::message::ExecRequest;
use crate::oauth::client::{oauth_item, sealed_exactly};
use crate::oauth::custody::{Current, TokenKey};
use crate::oauth::name_of;
use crate::oauth::refresh::{EXPIRY_SKEW_SECONDS, current, renew};
use crate::oauth::token::TokenSet;
use crate::secret::{WireRef, resolve_wire};

/// The binding item `wire` names, resolved, when it is `set`'s: the item the set was exchanged
/// under, never an older version than the exchange's. A newer one (a tag edited since, gates
/// turned on) is the same connector's, as long as its binding is still exactly the two hosts.
/// Its tags and signed gates are the current ones. A call resolves it, and so does a route
/// before it posts anything of the set.
///
/// # Errors
///
/// The resolver's refusals, `X_SECRET_FORMAT_UNSUPPORTED` for an item not sealed for OAuth,
/// `X_SECRET_VERSION_CONFLICT` for another item or an older version,
/// `X_SECRET_BINDING_MISMATCH` for a binding that is no longer exact.
pub(crate) async fn binding_item(
    exec: &Executor,
    key: &TokenKey,
    wire: &WireRef<'_>,
    set: &TokenSet,
) -> Result<Resolved, Refusal> {
    let sealed = resolve_wire(exec, key.org, key.connection, wire).await?;
    oauth_item(&sealed)?;
    if sealed.item_id != set.binding.item || sealed.version < set.binding.version {
        return Err(Code::SecretVersionConflict.into());
    }
    sealed_exactly(&sealed, &[&set.resource, &set.token_endpoint])?;
    Ok(sealed)
}

/// True when a call must refresh `set` first: it is about to expire and can be refreshed.
///
/// # Errors
///
/// `X_SECRET_EXPIRED` for an expired set without a refresh token.
fn refresh_due(set: &TokenSet, now: u64) -> Result<bool, Refusal> {
    if !set.expiring(now, EXPIRY_SKEW_SECONDS) {
        return Ok(false);
    }
    if set.refresh_token.is_none() && set.expiring(now, 0) {
        return Err(Code::SecretExpired.into());
    }
    Ok(set.refresh_token.is_some())
}

/// Which custodied token a call used.
pub(crate) struct CallToken {
    /// The custody it came from.
    pub key: TokenKey,
    /// The version it was read at: a 401 refreshes only if that is still current.
    pub version: u64,
    /// The connection's item, carried into the resolved secret.
    pub item: ItemId,
    /// Its version: with the item and the set's name, what the canonical request says.
    pub binding_version: u64,
    /// Its current sealed tags, for the gate.
    pub tags: Vec<String>,
    /// The gates sealed with the binding item, for the gate (104/25 step 14).
    pub gates: Option<SignedGates>,
    /// The refresh before the call went direct by the person's `fallback_direct`.
    pub fallback: bool,
    /// The token is about to expire and its binding item carries signed gates: the refresh was
    /// held back, and [`after_gate`] runs it once the call's gate passed.
    pub refresh_due: bool,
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
    let key = TokenKey {
        org: request.org,
        connection: request.connection.id,
        name,
    };
    let held = current(custody, &key).await?;
    if held.set.revoked {
        return Err(Code::SecretRevoked.into());
    }
    let sealed = binding_item(exec, &key, &wire, &held.set).await?;
    if !held.set.row_agrees(&request.connection.hosts) {
        return Err(Code::SecretBindingMismatch.into());
    }
    // About to expire: refreshed now through the call's proxy, whose login is resolved only
    // then. Under signed gates the refresh waits for the gate instead (review round 4, 4).
    let gated = sealed.signed_gates.is_some();
    let due = refresh_due(&held.set, exec.now())?;
    let (held, fallback) = if due && !gated {
        let login = egress::login(exec, request).await?;
        let hop = egress::hop(request, login.as_ref())?;
        renew(exec, custody, &key, held.version, None, hop.as_ref()).await?
    } else {
        (held, false)
    };
    let token = CallToken {
        key,
        version: held.version,
        item: spec.item,
        binding_version: sealed.version,
        tags: sealed.tags,
        gates: sealed.signed_gates,
        fallback,
        refresh_due: due && gated,
    };
    let resolved = resolved(&held, &token)?;
    Ok(Some((token, resolved)))
}

/// The refresh [`call_token`] held back, once the call's gate passed and its approval is spent:
/// the fresh token as the call's secret, through the call's `proxy`. `token` then names the
/// version read and whether the refresh went direct.
///
/// # Errors
///
/// As [`renew`].
pub(crate) async fn after_gate(
    exec: &Executor,
    token: &mut CallToken,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<Resolved, Refusal> {
    let custody = exec.oauth.as_deref().ok_or(Code::SecretNotFound)?;
    let (key, stale) = (&token.key, token.version);
    let (fresh, fallback) = renew(exec, custody, key, stale, None, proxy).await?;
    (token.version, token.fallback, token.refresh_due) = (fresh.version, fallback, false);
    resolved(&fresh, token)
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
        form: None,
        adapter: None,
        sign_in: Some(SignIn {
            token_set: token.key.name.clone(),
            binding_version: token.binding_version,
        }),
    })
}
