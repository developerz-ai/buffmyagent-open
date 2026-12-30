//! The token endpoint and the revocation endpoint, dialed through `Broker::fetch_via` like any
//! other upstream, through the call's proxy when it has one: a binding of exactly that host and
//! port, the address screened, and every redirect refused (the call is pinned, so a `3xx` is the answer and is refused here). The answer is read
//! to at most 64 KiB and parsed strictly; it never leaves this module as text.

use std::time::SystemTime;

use bma_broker::{
    BoundUrl, Call, Credential, Flag, Injection, Limits, LimitsInput, ProxyHop, Refusal, Scope,
    SecretBytes, sent,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::egress::Way;
use crate::executor::Executor;
use crate::oauth::client::ClientCredential;
use crate::oauth::token::{self, BindingItem, TokenSet, copy_secret, endpoint_binding};

/// The largest token endpoint answer read.
pub const MAX_ANSWER: u64 = 64 * 1024;

/// The longest `scope` kept.
const MAX_SCOPE: usize = 2048;

/// The longest `expires_in` believed: a year. A longer one is a malformed answer.
const MAX_EXPIRES_IN: u64 = 366 * 24 * 3600;

/// RFC 6749 section 5.2 error codes: the only upstream text a refusal may carry.
const KNOWN_ERRORS: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
];

/// A status and a body, at most [`MAX_ANSWER`] bytes.
pub(crate) struct Answer {
    pub status: u16,
    pub body: Bytes,
    /// The proxy failed and the person's `fallback_direct` sent the post direct.
    pub fallback: bool,
}

/// Posts `form` to `url`, bound to exactly its host. `client` authenticates a
/// `client_secret_basic` client (`authorization: Basic`, injected by the broker, so the value is
/// also scrubbed from the answer); a `client_secret_post` client's secret is in `form` already.
/// The caller passes only the token endpoint or a URL on its host and port. With `proxy`, the
/// post goes through it like the call it refreshes for: a proxy that fails is the proxy's
/// refusal, and direct only with `fallback_direct`.
///
/// # Errors
///
/// The broker's refusal; `X_HOST_REDIRECT_UNBOUND` for a redirect, which is never followed.
pub(crate) async fn post(
    exec: &Executor,
    url: &BoundUrl,
    form: Zeroizing<Vec<u8>>,
    client: Option<(&ClientCredential, &str)>,
    proxy: Option<&ProxyHop<'_>>,
) -> Result<Answer, Refusal> {
    let binding = endpoint_binding(url)?;
    let basic: Option<(Injection, SecretBytes)> =
        client.and_then(|(client, client_id)| client.basic(client_id));
    let credential = basic
        .as_ref()
        .map(|(injection, secret)| Credential { injection, secret });
    let scope = Scope::default();
    let limits = Limits::from(LimitsInput {
        max_response_bytes: Some(MAX_ANSWER),
        ..LimitsInput::default()
    });
    let call = Call {
        method: Method::POST,
        url: url.clone(),
        headers: vec![
            (
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
            ("accept".into(), "application/json".into()),
        ],
        // Zeroed when the last reference to the body is dropped.
        body: Bytes::from_owner(form),
        binding: &binding,
        scope: &scope,
        credential,
        // Pinned: a redirect is never re-sent anywhere.
        approval: true,
        plan: None,
        gate_matched: false,
        limits,
        session_tainted: false,
        time: SystemTime::now(),
    };
    // Watched on its own: a token refreshed for a call is not the call, which has not been sent by
    // that and has not been answered with the token endpoint's status.
    let (fetched, _) = sent::watch(Box::pin(exec.parts.broker.fetch_via(call, proxy))).await;
    let fetched = fetched?;
    let status = fetched.status;
    let fallback = fetched.flags().contains(&Flag::ProxyFallbackUsed);
    if (300..400).contains(&status) {
        return Err(Refusal::from(Code::HostRedirectUnbound).with_cause("token endpoint redirect"));
    }
    let body = fetched.body.collect().await?;
    Ok(Answer {
        status,
        body,
        fallback,
    })
}

/// The revocation endpoint an exchange records: `text` when it parses and is on
/// `token_endpoint`'s host and port, else none. The refresh token goes only to the token
/// endpoint's host, so metadata that points the revocation elsewhere is never followed.
pub(crate) fn recorded_revocation(
    text: Option<&str>,
    token_endpoint: &BoundUrl,
) -> Option<BoundUrl> {
    let url = BoundUrl::parse(text?).ok()?;
    let on_host = endpoint_binding(token_endpoint).is_ok_and(|binding| binding.check(&url).is_ok());
    on_host.then_some(url)
}

/// Revokes `set` at the endpoint its exchange recorded (RFC 7009), once, through `way`'s proxy,
/// and answers whether the provider accepted it and whether `fallback_direct` sent it direct.
/// Anything that keeps the revocation from going (no recorded endpoint, a proxy login that
/// cannot be resolved, a bad hop, a proxy that fails, the provider's refusal) answers
/// `(false, _)`: the caller forgets the set whatever happens. Never direct unless
/// `fallback_direct`. The caller has checked the set's binding item first: this posts tokens.
pub(crate) async fn revoke(exec: &Executor, set: &TokenSet, way: &Way<'_>) -> (bool, bool) {
    let Some(url) = &set.revocation_endpoint else {
        return (false, false);
    };
    // Read back from the sealed set: checked again, as at the exchange.
    if recorded_revocation(Some(url.as_str()), &set.token_endpoint).is_none() {
        return (false, false);
    }
    let auth = set.client.as_ref().map(|c| (c, set.client_id.as_str()));
    let Ok(login) = way.login(exec).await else {
        return (false, false);
    };
    let Ok(hop) = way.hop(login.as_ref()) else {
        return (false, false);
    };
    match post(exec, url, set.revoke_form(), auth, hop.as_ref()).await {
        Ok(answer) => ((200..300).contains(&answer.status), answer.fallback),
        Err(_) => (false, false),
    }
}

/// A successful token answer.
pub(crate) struct Granted {
    access: SecretBytes,
    refresh: Option<SecretBytes>,
    token_type: String,
    expires_in: Option<u64>,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct Wire {
    access_token: Zeroizing<String>,
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<Zeroizing<String>>,
    #[serde(default)]
    scope: Option<String>,
}

/// Parses a token answer. A `2xx` must carry a bearer access token of the right shape; fields
/// RFC 6749 does not name (`id_token`, `refresh_token_expires_in`) are ignored. Anything else
/// is the provider's refusal.
///
/// # Errors
///
/// `X_SECRET_REVOKED` for `invalid_grant`, `X_SECRET_NOT_GRANTED` for another refusal,
/// `X_SECRET_SOURCE_UNAVAILABLE` for a `5xx` or `429`, `X_SECRET_VALUE_INVALID` for a
/// malformed answer, `X_SECRET_FORMAT_UNSUPPORTED` for a token type other than bearer.
pub(crate) fn granted(answer: &Answer) -> Result<Granted, Refusal> {
    if !(200..300).contains(&answer.status) {
        return Err(refused(answer));
    }
    let wire: Wire = serde_json::from_slice(&answer.body)
        .map_err(|_| Refusal::from(Code::SecretValueInvalid).with_cause("token answer"))?;
    if !wire.token_type.eq_ignore_ascii_case("bearer") {
        return Err(Refusal::from(Code::SecretFormatUnsupported).with_cause("token_type"));
    }
    let scope_ok = wire.scope.as_ref().is_none_or(|scope| {
        scope.len() <= MAX_SCOPE && scope.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
    });
    let expires_ok = wire.expires_in.is_none_or(|at| at <= MAX_EXPIRES_IN);
    if !scope_ok || !expires_ok {
        return Err(Refusal::from(Code::SecretValueInvalid).with_cause("token answer"));
    }
    Ok(Granted {
        access: token::secret(&wire.access_token)?,
        refresh: wire
            .refresh_token
            .as_ref()
            .map(|t| token::secret(t.as_str()))
            .transpose()?,
        token_type: String::from("Bearer"),
        expires_in: wire.expires_in,
        scope: wire.scope,
    })
}

fn refused(answer: &Answer) -> Refusal {
    #[derive(Deserialize)]
    struct Error {
        error: String,
    }
    let error = serde_json::from_slice::<Error>(&answer.body).ok();
    match error.as_ref().map(|e| e.error.as_str()) {
        Some("invalid_grant") => Code::SecretRevoked.into(),
        Some(known) if KNOWN_ERRORS.contains(&known) => {
            Refusal::from(Code::SecretNotGranted).with_cause(known.to_owned())
        }
        _ if answer.status >= 500 || answer.status == 429 => Code::SecretSourceUnavailable.into(),
        _ => Code::SecretNotGranted.into(),
    }
}

/// Where a granted set came from.
pub(crate) struct Origin {
    pub token_endpoint: BoundUrl,
    pub client_id: String,
    pub resource: BoundUrl,
    pub binding: BindingItem,
    pub revocation_endpoint: Option<BoundUrl>,
}

impl Granted {
    /// The new set. From a refresh, `previous` gives what the answer left out: a provider that
    /// does not rotate (Google) sends no new refresh token, and the old one stays valid.
    /// `client` is the client secret the set keeps.
    pub(crate) fn into_set(
        self,
        now: u64,
        origin: Origin,
        previous: Option<&TokenSet>,
        client: Option<ClientCredential>,
    ) -> TokenSet {
        let refresh = self
            .refresh
            .or_else(|| previous.and_then(|set| set.refresh_token.as_ref().map(copy_secret)));
        let scope = self
            .scope
            .or_else(|| previous.and_then(|set| set.scope.clone()));
        TokenSet {
            access_token: self.access,
            refresh_token: refresh,
            token_type: self.token_type,
            expires_at: self.expires_in.map(|seconds| now.saturating_add(seconds)),
            scope,
            token_endpoint: origin.token_endpoint,
            client_id: origin.client_id,
            resource: origin.resource,
            client,
            binding: origin.binding,
            revoked: false,
            revocation_endpoint: origin.revocation_endpoint,
        }
    }
}
