//! Upstream OAuth token custody (slice 11): `exchange`, `refresh`, `forget`. Each takes the JSON
//! body of its `proto/oauth.v1.schema.json` message and answers references only, never a token.
//!
//! | Module | Holds |
//! |---|---|
//! | [`message`], [`schema`] | The messages and their schema |
//! | [`custody`] | [`TokenVault`] and [`RefreshLease`], the seams slice 25 and `105/06` fill, and their in-memory forms |
//! | [`token`] | [`TokenSet`], its sealed value, the form bodies: the access token only to the resource host, the refresh token only to the token endpoint host |
//! | [`client`] | A confidential client's secret: a reference resolved here, sent only to the token endpoint host |
//! | `form` | Form-encoded bodies, zeroed on drop |
//! | `endpoint` | The token and revocation endpoints, through `Broker::fetch_via`, redirects refused |
//! | `refresh` | Refresh before expiry, on a 401 and on request, one at a time per set |
//!
//! A message's `egress`, `proxy` and `items` obey `ExecRequest`'s rules (slice 20): both endpoints
//! go through that proxy, direct only with `fallback_direct`, answered as `proxy_fallback`.
//!
//! An executor holds custody through [`Executor::with_oauth`]; without it each call answers
//! `X_HELPER_UNSUPPORTED`. Production sealing is not here yet: [`MemoryVault`] keeps sets in
//! process memory until the managed vault (slice 25) and the helper's private vault (`105`)
//! implement [`TokenVault`].
//!
//! A set is filed under `bma://oauth-<40 hex>`, the first 160 bits of SHA-256 over org,
//! connection and attempt: the same attempt always names the same set, so `forget` by attempt
//! needs no index and a second exchange for one attempt is `X_SECRET_VERSION_CONFLICT`.

pub mod client;
pub mod custody;
mod endpoint;
mod form;
pub mod message;
pub(crate) mod refresh;
pub mod schema;
mod sealed;
pub mod token;

use bma_broker::{BoundUrl, Refusal};
use bma_types::{Code, ConnectionId, OrgId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use client::ClientCredential;
pub use custody::{
    BoxFuture, Current, LeaseGuard, MemoryLease, MemoryVault, OAuthCustody, RefreshLease, TokenKey,
    TokenVault,
};
pub use message::{
    ClientAuth, ClientSecret, ExchangeRequest, ForgetRequest, Forgotten, RefreshRequest, SealedRef,
    TokenRef,
};
pub use token::{BindingItem, TokenSet};

use crate::executor::Executor;
use crate::message::VERSION;
use crate::oauth::endpoint::Origin;
use crate::oauth::form::{CodeGrant, exchange_form};
use crate::oauth::token::endpoint_binding;
use crate::secret::resolve_wire;

/// The prefix of every custodied set's name.
const NAME_PREFIX: &str = "oauth-";

/// Exchanges an authorization code for a token set and seals it.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` without custody or for another `v`, `X_BROKER_REQUEST_INVALID`,
/// the URL refusals, `X_SECRET_BINDING_MISMATCH` unless the connector's sealed binding is
/// exactly the resource and token endpoint hosts and ports, the binding item's resolver refusals, the token endpoint's refusal,
/// `X_SECRET_VERSION_CONFLICT` for an attempt already exchanged.
pub async fn exchange(exec: &Executor, body: &[u8]) -> Result<Value, Refusal> {
    let custody = custody(exec)?;
    let request: ExchangeRequest = parse(body)?;
    let way = request.way();
    way.admit(exec)?;
    check_attempt(&request.attempt)?;
    let fields = [
        ("code", request.code.as_str(), 4096),
        ("verifier", request.verifier.as_str(), 128),
        ("redirect_uri", request.redirect_uri.as_str(), 2048),
        ("client_id", request.client_id.as_str(), 2048),
    ];
    for (name, text, max) in fields {
        if !(1..=max).contains(&text.len()) || !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid(name));
        }
    }
    let token_endpoint = BoundUrl::parse(&request.token_endpoint)?;
    let resource = BoundUrl::parse(&request.resource)?;
    let key = key(request.org, request.connection, &request.attempt);
    let grant = CodeGrant {
        code: &request.code,
        verifier: &request.verifier,
        redirect_uri: &request.redirect_uri,
        client_id: &request.client_id,
        resource: &resource,
    };
    // The connector's sealed binding must be exactly both hosts before anything is sent: a
    // resource the app made up never gets a token, and no code goes to a token endpoint it made
    // up.
    let sealed = resolve_wire(
        exec,
        request.org,
        request.connection,
        &request.binding.wire(),
    )
    .await?;
    client::sealed_exactly(&sealed, &[&resource, &token_endpoint])?;
    let client = match &request.client_secret {
        Some(spec) => Some(
            client::resolve(exec, request.org, request.connection, spec, &token_endpoint).await?,
        ),
        None => None,
    };
    let login = way.login(exec).await?;
    let hop = way.hop(login.as_ref())?;
    let form = exchange_form(&grant, client.as_ref());
    let auth = client.as_ref().map(|c| (c, request.client_id.as_str()));
    let answer = endpoint::post(exec, &token_endpoint, form, auth, hop.as_ref()).await?;
    let origin = Origin {
        token_endpoint,
        client_id: request.client_id.clone(),
        resource,
        binding: BindingItem {
            item: sealed.item_id,
            version: sealed.version,
        },
    };
    let set = endpoint::granted(&answer)?.into_set(exec.now(), origin, None, client);
    let answer = TokenRef {
        secret_ref: key.secret_ref(),
        expires_at: set.expires_at,
        scope: set.scope.clone(),
        proxy_fallback: answer.fallback,
    };
    custody.vault.put(&key, None, set).await?;
    to_value(&answer)
}

/// Refreshes a sealed token set now.
///
/// # Errors
///
/// As [`exchange`], and `X_SECRET_NOT_FOUND`, `X_SECRET_EXPIRED` without a refresh token,
/// `X_SECRET_REVOKED` for `invalid_grant`, `X_SECRET_LOCKED`.
pub async fn refresh(exec: &Executor, body: &[u8]) -> Result<Value, Refusal> {
    let custody = custody(exec)?;
    let request: RefreshRequest = parse(body)?;
    let way = request.way();
    way.admit(exec)?;
    let key = named(request.org, request.connection, &request.secret_ref)?;
    let held = custody
        .vault
        .current(&key)
        .await?
        .ok_or(Code::SecretNotFound)?;
    let client = match &request.client_secret {
        Some(spec) => {
            let endpoint = &held.set.token_endpoint;
            Some(client::resolve(exec, request.org, request.connection, spec, endpoint).await?)
        }
        None => None,
    };
    let login = way.login(exec).await?;
    let hop = way.hop(login.as_ref())?;
    let (fresh, fallback) =
        refresh::renew(exec, custody, &key, held.version, client, hop.as_ref()).await?;
    to_value(&TokenRef {
        secret_ref: key.secret_ref(),
        expires_at: fresh.set.expires_at,
        scope: fresh.set.scope.clone(),
        proxy_fallback: fallback,
    })
}

/// Revokes and destroys a sealed token set. The revocation is tried once; the set is destroyed
/// whether the provider accepted it or not, and the answer says which.
///
/// # Errors
///
/// As [`exchange`], and `X_HOST_NOT_BOUND` for a revocation endpoint off the token endpoint's
/// host (nothing is forgotten then).
pub async fn forget(exec: &Executor, body: &[u8]) -> Result<Value, Refusal> {
    let custody = custody(exec)?;
    let request: ForgetRequest = parse(body)?;
    let way = request.way();
    way.admit(exec)?;
    let key = match (&request.secret_ref, &request.attempt) {
        (Some(secret_ref), None) => named(request.org, request.connection, secret_ref)?,
        (None, Some(attempt)) => {
            check_attempt(attempt)?;
            key(request.org, request.connection, attempt)
        }
        _ => return Err(invalid("secret_ref or attempt")),
    };
    let revocation = request
        .revocation_endpoint
        .as_deref()
        .map(BoundUrl::parse)
        .transpose()?;
    let Some(held) = custody.vault.current(&key).await? else {
        return to_value(&Forgotten {
            forgotten: false,
            revoked: false,
            proxy_fallback: false,
        });
    };
    let (mut revoked, mut proxy_fallback) = (false, false);
    if let Some(url) = revocation {
        // The refresh token goes only to the token endpoint's host: metadata that points the
        // revocation elsewhere is refused, not followed.
        endpoint_binding(&held.set.token_endpoint)?.check(&url)?;
        let auth = held
            .set
            .client
            .as_ref()
            .map(|c| (c, held.set.client_id.as_str()));
        // A bad login refuses, nothing forgotten; a proxy that fails is a revocation not done.
        let login = way.login(exec).await?;
        let hop = way.hop(login.as_ref())?;
        let form = held.set.revoke_form();
        if let Ok(answer) = endpoint::post(exec, &url, form, auth, hop.as_ref()).await {
            revoked = (200..300).contains(&answer.status);
            proxy_fallback = answer.fallback;
        }
    }
    let forgotten = custody.vault.forget(&key).await?;
    to_value(&Forgotten {
        forgotten,
        revoked,
        proxy_fallback,
    })
}

/// The `bma://` name a custodied set is filed under, when `reference` is one.
pub(crate) fn name_of(reference: &str) -> Option<String> {
    let name = reference.strip_prefix("bma://")?;
    let hex = name.strip_prefix(NAME_PREFIX)?;
    let ok = hex.len() == 40
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| name.to_owned())
}

fn key(org: OrgId, connection: ConnectionId, attempt: &str) -> TokenKey {
    let digest = Sha256::digest(format!("{org}\n{connection}\n{attempt}").as_bytes());
    let hex = hex::encode(digest);
    TokenKey {
        org,
        connection,
        name: format!("{NAME_PREFIX}{}", &hex[..40]),
    }
}

fn named(org: OrgId, connection: ConnectionId, secret_ref: &str) -> Result<TokenKey, Refusal> {
    let name = name_of(secret_ref).ok_or(Code::SecretReferenceInvalid)?;
    Ok(TokenKey {
        org,
        connection,
        name,
    })
}

fn check_attempt(attempt: &str) -> Result<(), Refusal> {
    let ok = (1..=128).contains(&attempt.len())
        && attempt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(()) } else { Err(invalid("attempt")) }
}

fn custody(exec: &Executor) -> Result<&OAuthCustody, Refusal> {
    exec.oauth
        .as_deref()
        .ok_or_else(|| Refusal::from(Code::HelperUnsupported).with_cause("oauth custody"))
}

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

/// Strict parse, the version first: another `v` is `X_HELPER_UNSUPPORTED`. A serde message can
/// quote the input, so only the category goes out.
fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Refusal> {
    #[derive(serde::Deserialize)]
    struct Peek {
        v: Option<Value>,
    }
    let peek: Peek = serde_json::from_slice(body).map_err(|_| invalid("syntax"))?;
    if peek.v != Some(Value::from(VERSION)) {
        return Err(Code::HelperUnsupported.into());
    }
    serde_json::from_slice(body).map_err(|_| invalid("shape"))
}

fn to_value<T: Serialize>(answer: &T) -> Result<Value, Refusal> {
    serde_json::to_value(answer).map_err(|_| Code::BrokerRequestInvalid.into())
}
