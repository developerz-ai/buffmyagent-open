//! [`TokenSet`]: an upstream's tokens as the executor holds them, their sealed form, and the
//! bodies sent to the token endpoint. The split of the two tokens is by host, in code: the access
//! token goes only to the resource host ([`TokenSet::access_binding`]), the refresh token only to
//! the token endpoint host ([`endpoint_binding`]), each inside its own form or header.
//!
//! This file reads token bytes (to build a form, the sealed value, the access credential), so it
//! is listed in `tests/workspace_policy.rs`.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::{Binding, BoundUrl, HostPattern, Refusal, SecretBytes};
use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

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
    /// token_endpoint, token_type}` (keys in JCS order), absent values `null`.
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
        let fields = [
            ("access_token", Value::Text(Some(access))),
            ("client_id", Value::Text(Some(&self.client_id))),
            ("expires_at", Value::Number(self.expires_at)),
            ("refresh_token", Value::Text(refresh)),
            ("scope", Value::Text(self.scope.as_deref())),
            (
                "token_endpoint",
                Value::Text(Some(self.token_endpoint.as_str())),
            ),
            ("token_type", Value::Text(Some(&self.token_type))),
        ];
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
        }
        let sealed: Sealed = serde_json::from_slice(bytes)
            .map_err(|_| Refusal::from(Code::SecretFormatUnsupported))?;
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
        })
    }

    /// `grant_type=refresh_token`, for the token endpoint only.
    ///
    /// # Errors
    ///
    /// `X_SECRET_EXPIRED` when the set has no refresh token.
    pub(crate) fn refresh_form(&self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let refresh = self.refresh_token.as_ref().ok_or(Code::SecretExpired)?;
        let mut form = Form::default();
        form.pair("grant_type", b"refresh_token");
        form.pair("refresh_token", refresh.expose());
        form.pair("client_id", self.client_id.as_bytes());
        form.pair("resource", self.resource.as_str().as_bytes());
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
        form.0
    }
}

/// What 103 hands `exchange`: the code and the PKCE verifier, for the token endpoint only.
pub(crate) struct CodeGrant<'a> {
    pub code: &'a str,
    pub verifier: &'a str,
    pub redirect_uri: &'a str,
    pub client_id: &'a str,
    pub resource: &'a BoundUrl,
}

/// `grant_type=authorization_code` with PKCE and the RFC 8707 `resource`.
pub(crate) fn exchange_form(grant: &CodeGrant<'_>) -> Zeroizing<Vec<u8>> {
    let mut form = Form::default();
    form.pair("grant_type", b"authorization_code");
    form.pair("code", grant.code.as_bytes());
    form.pair("redirect_uri", grant.redirect_uri.as_bytes());
    form.pair("client_id", grant.client_id.as_bytes());
    form.pair("code_verifier", grant.verifier.as_bytes());
    form.pair("resource", grant.resource.as_str().as_bytes());
    form.0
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

/// `application/x-www-form-urlencoded`, every byte but the unreserved ones percent-encoded.
struct Form(Zeroizing<Vec<u8>>);

impl Default for Form {
    // Reserved up front, as for the sealed value: two tokens or a code and a verifier of at most
    // 4 KiB each, a URL, the bounded message fields, each byte at most three when encoded.
    fn default() -> Self {
        let most = 2 * MAX_TOKEN + bma_broker::MAX_URL_BYTES + 4096;
        Self(Zeroizing::new(Vec::with_capacity(3 * most + 1024)))
    }
}

impl Form {
    fn pair(&mut self, name: &str, value: &[u8]) {
        if !self.0.is_empty() {
            self.0.push(b'&');
        }
        for (at, part) in [name.as_bytes(), value].into_iter().enumerate() {
            if at == 1 {
                self.0.push(b'=');
            }
            for &byte in part {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                    self.0.push(byte);
                } else {
                    let hex = b"0123456789ABCDEF";
                    self.0.extend_from_slice(&[
                        b'%',
                        hex[usize::from(byte >> 4)],
                        hex[usize::from(byte & 15)],
                    ]);
                }
            }
        }
    }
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
