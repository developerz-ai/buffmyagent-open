//! A [`TokenSet`]'s sealed value: the JCS object the vault seals (plan step 4), and reading it
//! back. The resource and the binding item are the sealed binding's, not the value's. A revoked set adds
//! `"revoked":true`, a set with a recorded revocation endpoint `"revocation_endpoint"`; any other
//! set's value has no such key, so a set sealed before a key existed reads back without it.
//!
//! This file reads token bytes to write them into the sealed value, so it is listed in
//! `tests/workspace_policy.rs`.

#![allow(clippy::disallowed_methods)]

use bma_broker::{BoundUrl, Refusal};
use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::oauth::client::{ClientCredential, auth_name};
use crate::oauth::message::ClientAuth;
use crate::oauth::token::{BindingItem, TokenSet, secret};

impl TokenSet {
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
        ]);
        if let Some(url) = &self.revocation_endpoint {
            fields.push(("revocation_endpoint", Value::Text(Some(url.as_str()))));
        }
        if self.revoked {
            fields.push(("revoked", Value::True));
        }
        fields.extend([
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
                Value::True => out.extend_from_slice(b"true"),
            }
        }
        out.push(b'}');
        Ok(out)
    }

    /// Reads a sealed value back, with the resource and binding item from the sealed binding.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED` for anything but the exact shape.
    pub fn from_sealed_value(
        bytes: &[u8],
        resource: BoundUrl,
        binding: BindingItem,
    ) -> Result<Self, Refusal> {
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
            #[serde(default)]
            revoked: bool,
            #[serde(default)]
            revocation_endpoint: Option<String>,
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
        let revocation_endpoint = sealed
            .revocation_endpoint
            .as_deref()
            .map(BoundUrl::parse)
            .transpose()?;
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
            binding,
            revoked: sealed.revoked,
            revocation_endpoint,
        })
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
    True,
}

impl Value<'_> {
    fn len(&self) -> usize {
        match self {
            Value::Text(text) => text.map_or(4, str::len),
            Value::Number(_) => 20,
            Value::True => 4,
        }
    }
}
