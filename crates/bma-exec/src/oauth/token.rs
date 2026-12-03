//! [`TokenSet`]: an upstream's tokens as the executor holds them, their sealed form, and the
//! bodies sent to the token endpoint. The split of the two tokens is by host, in code: the access
//! token goes only to the resource host ([`TokenSet::access_binding`]), the refresh token only to
//! the token endpoint host ([`endpoint_binding`]), each inside its own form or header. A
//! confidential client's secret, when there is one, goes with them to the token endpoint only.
//!
//! This file reads token bytes (to build a form, the sealed value, the access credential), so it
//! is listed in `tests/workspace_policy.rs`.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::{Binding, BoundUrl, HostPattern, Refusal, SecretBytes};
use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::oauth::client::{ClientCredential, auth_name, post_client};
use crate::oauth::form::Form;
use crate::oauth::message::ClientAuth;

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
            .finish_non_exhaustive()
    }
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

    /// True when the access token expires within `skew` seconds of `now`.
    #[must_use]
    pub fn expiring(&self, now: u64, skew: u64) -> bool {
        self.expires_at
            .is_some_and(|at| now.saturating_add(skew) >= at)
    }

    /// The sealed value: JCS `{access_token, client_id, expires_at, refresh_token, scope,
    /// token_endpoint, token_type}` (keys in JCS order), absent values `null`. A confidential
    /// client's set adds `client_auth` and `client_secret`; a public client's has neither key, so
    /// its sealed form is unchanged.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a token that is not text.
    pub fn sealed_value(&self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let refresh = self
            .refresh_token
            .as_ref()
            .map(|t| text(t.expose()))
            .transpose()?;
        let access = text(self.access_token.expose())?;
        let client = match &self.client {
            Some(client) => Some((auth_name(client.method), text(client.secret.expose())?)),
            None => None,
        };
        let mut fields = vec![("access_token", Value::Text(Some(access)))];
        if let Some((method, _)) = client {
            fields.push(("client_auth", Value::Text(Some(method))));
        }
        fields.push(("client_id", Value::Text(Some(&self.client_id))));
        if let Some((_, secret)) = client {
            fields.push(("client_secret", Value::Text(Some(secret))));
        }
        fields.extend([
            ("expires_at", Value::Number(self.expires_at)),
            ("refresh_token", Value::Text(refresh)),
            ("scope", Value::Text(self.scope.as_deref())),
            (
                "token_endpoint",
                Value::Text(Some(self.token_endpoint.as_str())),
            ),
            ("token_type", Value::Text(Some(&self.token_type))),
        ]);
        // Reserved up front: a reallocation would leave a copy of a token in freed memory.
        let size: usize = fields.iter().map(|(_, value)| value.len()).sum();
        let mut out = Zeroizing::new(Vec::with_capacity(2 * size + 256));
        for (at, (name, value)) in fields.iter().enumerate() {
            out.push(if at == 0 { b'{' } else { b',' });
            json_string(&mut out, name);
            out.push(b':');
            match value {
                Value::Text(Some(text)) => json_string(&mut out, text),
                Value::Number(Some(number)) => out.extend_from_slice(number.to_string().as_bytes()),
                Value::Text(None) | Value::Number(None) => out.extend_from_slice(b"null"),
            }
        }
        out.push(b'}');
        Ok(out)
    }

    /// Reads a sealed value back, with the resource from the sealed binding.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED` for anything but the exact shape.
    pub fn from_sealed_value(bytes: &[u8], resource: BoundUrl) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Sealed {
            access_token: Zeroizing<String>,
            refresh_token: Option<Zeroizing<String>>,
            token_type: String,
            expires_at: Option<u64>,
            scope: Option<String>,
            token_endpoint: String,
            client_id: String,
            #[serde(default)]
            client_auth: Option<ClientAuth>,
            #[serde(default)]
            client_secret: Option<Zeroizing<String>>,
        }
        let sealed: Sealed = serde_json::from_slice(bytes)
            .map_err(|_| Refusal::from(Code::SecretFormatUnsupported))?;
        let client = match (sealed.client_auth, &sealed.client_secret) {
            (Some(method), Some(value)) => Some(ClientCredential {
                secret: secret(value.as_str())?,
                method,
            }),
            (None, None) => None,
            _ => return Err(Code::SecretFormatUnsupported.into()),
        };
        Ok(Self {
            access_token: secret(&sealed.access_token)?,
            refresh_token: sealed
                .refresh_token
                .as_ref()
                .map(|t| secret(t.as_str()))
                .transpose()?,
            token_type: sealed.token_type,
            expires_at: sealed.expires_at,
            scope: sealed.scope,
            token_endpoint: BoundUrl::parse(&sealed.token_endpoint)?,
            client_id: sealed.client_id,
            resource,
            client,
        })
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

/// A JSON string as JCS writes it (serde_json's escaping is the same for strings).
fn json_string(out: &mut Vec<u8>, text: &str) {
    // Writing a `&str` into a `Vec` cannot fail.
    let _ = serde_json::to_writer(&mut *out, text);
}

fn text(bytes: &[u8]) -> Result<&str, Refusal> {
    std::str::from_utf8(bytes).map_err(|_| Refusal::from(Code::SecretValueInvalid))
}

/// One value of the sealed form.
enum Value<'a> {
    Text(Option<&'a str>),
    Number(Option<u64>),
}

impl Value<'_> {
    fn len(&self) -> usize {
        match self {
            Value::Text(text) => text.map_or(4, str::len),
            Value::Number(_) => 20,
        }
    }
}
