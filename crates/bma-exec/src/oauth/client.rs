//! A confidential client's secret (slice 11, step 9): resolved by the same resolver as every
//! other secret, checked against the token endpoint, kept with the sealed token set and sent
//! only to the token endpoint's host and port, as HTTP Basic or a form field.
//!
//! This file reads the client secret's bytes (to encode it for Basic or the form), so it is
//! listed in `tests/workspace_policy.rs`.

#![allow(clippy::disallowed_methods)]

use std::fmt;

use bma_broker::{BoundUrl, Injection, Refusal, SecretBytes};
use bma_resolve::{ResolveInput, SecretControl};
use bma_types::{Code, ConnectionId, OrgId};

use crate::executor::Executor;
use crate::oauth::form::{Form, encoded};
use crate::oauth::message::{ClientAuth, ClientSecret};
use crate::oauth::token::{MAX_TOKEN, copy_secret};
use crate::secret::{SOURCE_DEADLINE, current_of, sealed_items, secret_ref, with_resolver};

/// A resolved client secret and how it is sent. `Debug` prints the method only.
pub struct ClientCredential {
    /// The value. Sent only to the token endpoint.
    pub secret: SecretBytes,
    /// Basic or form.
    pub method: ClientAuth,
}

impl fmt::Debug for ClientCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredential")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// Resolves `spec` for the set of `connection` whose token endpoint is `token_endpoint`.
///
/// # Errors
///
/// The resolver's refusals (`X_SECRET_REVOKED`, `X_SECRET_EXPIRED`,
/// `X_SECRET_VERSION_CONFLICT`, ...), `X_HOST_NOT_BOUND` when the sealed binding does not admit
/// the token endpoint, `X_SECRET_VALUE_INVALID` for a value that is not 1 to 4096 visible ASCII
/// bytes.
pub(crate) async fn resolve(
    exec: &Executor,
    org: OrgId,
    connection: ConnectionId,
    spec: &ClientSecret,
    token_endpoint: &BoundUrl,
) -> Result<ClientCredential, Refusal> {
    let reference = secret_ref(&spec.reference, spec.item)?;
    let items = sealed_items(org, &spec.items)?;
    let current = current_of(&spec.items);
    let control = SecretControl {
        revoked: spec.revoked,
        expires_at: spec.expires_at,
    };
    let deadline = std::time::Instant::now() + SOURCE_DEADLINE;
    let resolved = with_resolver(exec, move |resolver, cache| {
        let input = ResolveInput {
            org,
            connection_id: connection,
            reference: &reference,
            fallback: &[],
            control,
            row_hosts: &[],
            items: &items,
            current: &current,
            deadline,
        };
        Ok(resolver.resolve(&input, cache)?)
    })
    .await?;
    // Only where its own sealed binding allows: the token endpoint must be one of its hosts.
    resolved.binding.check(token_endpoint)?;
    let secret = client_secret(resolved.secret)?;
    Ok(ClientCredential {
        secret,
        method: spec.method,
    })
}

/// The client secret a refresh uses: the request's when it brings one, else the set's own.
pub(crate) fn or_sealed(
    fresh: Option<ClientCredential>,
    sealed: Option<&ClientCredential>,
) -> Option<ClientCredential> {
    fresh.or_else(|| sealed.map(ClientCredential::copy))
}

/// `client_secret` in the body, for a `client_secret_post` client only.
pub(crate) fn post_client(form: &mut Form, client: Option<&ClientCredential>) {
    if let Some(client) = client.filter(|c| c.method == ClientAuth::ClientSecretPost) {
        form.pair("client_secret", client.secret.expose());
    }
}

pub(crate) fn auth_name(method: ClientAuth) -> &'static str {
    match method {
        ClientAuth::ClientSecretBasic => "client_secret_basic",
        ClientAuth::ClientSecretPost => "client_secret_post",
    }
}

impl ClientCredential {
    /// A second locked copy, for the next version of the set.
    #[must_use]
    pub fn copy(&self) -> Self {
        Self {
            secret: copy_secret(&self.secret),
            method: self.method,
        }
    }

    /// The `authorization: Basic` credential of a `client_secret_basic` client: the user name is
    /// the form-encoded client id, the value the form-encoded secret (RFC 6749 section 2.3.1).
    #[must_use]
    pub(crate) fn basic(&self, client_id: &str) -> Option<(Injection, SecretBytes)> {
        if self.method != ClientAuth::ClientSecretBasic {
            return None;
        }
        let username = String::from_utf8_lossy(&encoded(client_id.as_bytes())).into_owned();
        let mut value = encoded(self.secret.expose());
        // Moved out of the zeroizing buffer into the locked one, without a copy.
        Some((
            Injection::Basic { username },
            SecretBytes::new(std::mem::take(&mut *value)),
        ))
    }
}

/// A resolved client secret, after the same shape check as a token.
pub(crate) fn client_secret(value: SecretBytes) -> Result<SecretBytes, Refusal> {
    let ok = (1..=MAX_TOKEN).contains(&value.expose().len())
        && value.expose().iter().all(u8::is_ascii_graphic);
    if ok {
        Ok(value)
    } else {
        Err(Code::SecretValueInvalid.into())
    }
}
