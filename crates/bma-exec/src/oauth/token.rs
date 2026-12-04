//! [`TokenSet`]: an upstream's tokens as the executor holds them, their sealed form, and the
//! bodies sent to the token endpoint. The split of the two tokens is by host, in code: the access
//! token goes only to the resource host ([`TokenSet::access_binding`]), the refresh token only to
//! the token endpoint host ([`endpoint_binding`]), each inside its own form or header. A
//! confidential client's secret, when there is one, goes with them to the token endpoint only.
//!
//! This file reads token bytes (to build a form, the access credential), so it is listed in
//! `tests/workspace_policy.rs`. The sealed value is `sealed.rs`.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::{Binding, BoundUrl, HostPattern, Refusal, SecretBytes};
use bma_types::{Code, ItemId};
use zeroize::Zeroizing;

use crate::oauth::client::{ClientCredential, post_client};
use crate::oauth::form::Form;

/// The longest token accepted, in bytes.
pub const MAX_TOKEN: usize = 4096;

/// An upstream's token set. `Debug` prints no token.
pub struct TokenSet {
    /// Sent only to the resource host, as `authorization: Bearer`.
    pub access_token: SecretBytes,
    /// Sent only to the token endpoint host, in a form body.
    pub refresh_token: Option<SecretBytes>,
    /// `Bearer`, as the token endpoint wrote it.
    pub token_type: String,
    /// Unix seconds, when the token endpoint said.
    pub expires_at: Option<u64>,
    /// The scope granted, as the token endpoint wrote it.
    pub scope: Option<String>,
    /// The token endpoint, parsed once.
    pub token_endpoint: BoundUrl,
    /// The client the tokens were issued to.
    pub client_id: String,
    /// The resource server (RFC 8707): the access token's one host. Part of the sealed binding,
    /// not of the sealed value.
    pub resource: BoundUrl,
    /// A confidential client's secret, sent only to the token endpoint host. `None`: a public
    /// client.
    pub client: Option<ClientCredential>,
    /// The connector's binding item at the exchange: every call must carry this item at this
    /// version or a later one, and its current tags are the call's. Part of the sealed binding, not of the
    /// sealed value.
    pub binding: BindingItem,
    /// The provider answered `invalid_grant`: the refresh token is dead, and every call answers
    /// `X_SECRET_REVOKED` without a request until the set is forgotten.
    pub revoked: bool,
    /// RFC 7009: where a forget revokes the set, recorded by the exchange that made it and only
    /// when it is on the token endpoint's host and port. `None` (and every set sealed before
    /// this field): a forget destroys the set here and revokes nothing upstream.
    pub revocation_endpoint: Option<BoundUrl>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("refresh", &self.refresh_token.is_some())
            .field("token_endpoint", &self.token_endpoint.host())
            .field("resource", &self.resource.host())
            .field("client", &self.client.as_ref().map(|c| c.method))
            .field("binding", &self.binding)
            .field("revoked", &self.revoked)
            .field("revocation", &self.revocation_endpoint.is_some())
            .finish_non_exhaustive()
    }
}

/// The connector's sealed binding item a token set was exchanged under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingItem {
    /// The item.
    pub item: ItemId,
    /// Its version at the exchange.
    pub version: u64,
}

/// The binding of exactly `url`'s host and port.
///
/// # Errors
///
/// `X_HOST_URL_INVALID` for a host that is not a pattern.
pub fn endpoint_binding(url: &BoundUrl) -> Result<Binding, Refusal> {
    let host = HostPattern::parse(&url.host().to_string())?;
    Ok(Binding::new(vec![host], vec![url.port()], false))
}

impl TokenSet {
    /// The access token as a credential of its own.
    #[must_use]
    pub fn access_secret(&self) -> SecretBytes {
        copy_secret(&self.access_token)
    }

    /// The access token's binding: the resource host and port, nothing else.
    ///
    /// # Errors
    ///
    /// As [`endpoint_binding`].
    pub fn access_binding(&self) -> Result<Binding, Refusal> {
        endpoint_binding(&self.resource)
    }

    /// This set, marked revoked: what is kept after `invalid_grant`.
    #[must_use]
    pub fn revoked_copy(&self) -> Self {
        Self {
            access_token: copy_secret(&self.access_token),
            refresh_token: self.refresh_token.as_ref().map(copy_secret),
            token_type: self.token_type.clone(),
            expires_at: self.expires_at,
            scope: self.scope.clone(),
            token_endpoint: self.token_endpoint.clone(),
            client_id: self.client_id.clone(),
            resource: self.resource.clone(),
            client: self.client.as_ref().map(ClientCredential::copy),
            binding: self.binding,
            revoked: true,
            revocation_endpoint: self.revocation_endpoint.clone(),
        }
    }

    /// True when the connection row's hosts agree with this set: the row names the resource
    /// host, and nothing but it and the token endpoint host (the set's sealed binding hosts).
    #[must_use]
    pub fn row_agrees(&self, row: &[String]) -> bool {
        let resource = self.resource.host().to_string();
        let endpoint = self.token_endpoint.host().to_string();
        let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        row.iter().any(|host| same(host, &resource))
            && row
                .iter()
                .all(|host| same(host, &resource) || same(host, &endpoint))
    }

    /// True when the access token expires within `skew` seconds of `now`.
    #[must_use]
    pub fn expiring(&self, now: u64, skew: u64) -> bool {
        self.expires_at
            .is_some_and(|at| now.saturating_add(skew) >= at)
    }

    /// `grant_type=refresh_token`, for the token endpoint only, with `client`'s secret when it is
    /// a `client_secret_post` client.
    ///
    /// # Errors
    ///
    /// `X_SECRET_EXPIRED` when the set has no refresh token.
    pub(crate) fn refresh_form(
        &self,
        client: Option<&ClientCredential>,
    ) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let refresh = self.refresh_token.as_ref().ok_or(Code::SecretExpired)?;
        let mut form = Form::default();
        form.pair("grant_type", b"refresh_token");
        form.pair("refresh_token", refresh.expose());
        form.pair("client_id", self.client_id.as_bytes());
        form.pair("resource", self.resource.as_str().as_bytes());
        post_client(&mut form, client);
        Ok(form.0)
    }

    /// An RFC 7009 revocation of the refresh token, else the access token.
    pub(crate) fn revoke_form(&self) -> Zeroizing<Vec<u8>> {
        let mut form = Form::default();
        match &self.refresh_token {
            Some(refresh) => {
                form.pair("token", refresh.expose());
                form.pair("token_type_hint", b"refresh_token");
            }
            None => {
                form.pair("token", self.access_token.expose());
                form.pair("token_type_hint", b"access_token");
            }
        }
        form.pair("client_id", self.client_id.as_bytes());
        post_client(&mut form, self.client.as_ref());
        form.0
    }
}

/// A second locked copy of a token: the refresh token a provider did not replace.
pub(crate) fn copy_secret(token: &SecretBytes) -> SecretBytes {
    SecretBytes::new(token.expose().to_vec())
}

/// A token as a secret, after its shape check: 1 to [`MAX_TOKEN`] visible ASCII bytes, so it can
/// only ever be a header value.
pub(crate) fn secret(text: &str) -> Result<SecretBytes, Refusal> {
    let ok = (1..=MAX_TOKEN).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic());
    if !ok {
        return Err(Code::SecretValueInvalid.into());
    }
    Ok(SecretBytes::new(text.as_bytes().to_vec()))
}
