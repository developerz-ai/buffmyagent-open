//! A confidential client's secret (slice 11, step 9): resolved by the same resolver as every
//! other secret, checked against the token endpoint, kept with the sealed token set and sent
//! only to the token endpoint's host and port, as HTTP Basic or a form field.
//!
//! This file reads the client secret's bytes (to encode it for Basic or the form), so it is
//! listed in `tests/workspace_policy.rs`.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::fmt;

use bma_broker::{BoundUrl, Injection, Refusal, SecretBytes};
use bma_resolve::Resolved;
use bma_types::{Code, ConnectionId, OrgId};

use crate::executor::Executor;
use crate::oauth::form::{Form, encoded};
use crate::oauth::message::{ClientAuth, ClientSecret};
use crate::oauth::token::{MAX_TOKEN, copy_secret};
use crate::secret::resolve_ungated;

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
/// `X_SECRET_VERSION_CONFLICT`, ...), `X_HELPER_APPROVAL_REFUSED` for a secret under signed
/// gates (this route has no proof to check), `X_SECRET_FORMAT_UNSUPPORTED` for an item not
/// sealed for OAuth ([`oauth_item`]), `X_SECRET_BINDING_MISMATCH` when the sealed binding is not
/// exactly the token endpoint, `X_SECRET_VALUE_INVALID` for a value that is not 1 to 4096
/// visible ASCII bytes.
pub(crate) async fn resolve(
    exec: &Executor,
    org: OrgId,
    connection: ConnectionId,
    spec: &ClientSecret,
    token_endpoint: &BoundUrl,
) -> Result<ClientCredential, Refusal> {
    let resolved = resolve_ungated(exec, org, connection, &spec.wire()).await?;
    oauth_item(&resolved)?;
    // Bound to exactly the token endpoint: nowhere else could it be sent.
    sealed_exactly(&resolved, &[token_endpoint])?;
    let secret = client_secret(resolved.secret)?;
    Ok(ClientCredential {
        secret,
        method: spec.method,
    })
}

/// An item the OAuth routes may take, as a connector's binding item or as a client secret: one
/// the person sealed with the injection `oauth_access_token`. The injection is sealed, so the app
/// cannot offer an API key here: sealed to go out as a bearer, a header or a database password,
/// it would reach a path of the app's choosing as HTTP Basic or a form field. The other way
/// round holds too: the call routes refuse an item of this injection.
pub(crate) fn oauth_item(resolved: &Resolved) -> Result<(), Refusal> {
    if resolved.inject == Injection::OauthAccessToken {
        Ok(())
    } else {
        Err(Refusal::from(Code::SecretFormatUnsupported).with_cause("not sealed for oauth"))
    }
}

/// True when `resolved`'s sealed binding is exactly `urls`' hosts and ports: every sealed host
/// an exact name (no `*.` pattern) that one of them names, every one of them named, and the
/// sealed ports their ports. Admitting them is not enough: a wildcard or an extra host would let
/// an app point the secret at a host it controls.
///
/// The guarantee is per org: the vault format seals no connection id yet, so any item of the
/// org whose binding is exactly these hosts passes (follow-up: seal the connection id).
pub(crate) fn sealed_exactly(resolved: &Resolved, urls: &[&BoundUrl]) -> Result<(), Refusal> {
    let named = |host: &String| {
        !host.contains('*')
            && urls
                .iter()
                .any(|url| host.eq_ignore_ascii_case(&url.host().to_string()))
    };
    let covered = urls.iter().all(|url| {
        let host = url.host().to_string();
        resolved.hosts.iter().any(|h| h.eq_ignore_ascii_case(&host))
    });
    let sealed_ports: BTreeSet<u16> = if resolved.ports.is_empty() {
        BTreeSet::from([443])
    } else {
        resolved.ports.iter().copied().collect()
    };
    let ports: BTreeSet<u16> = urls.iter().map(|url| url.port()).collect();
    if resolved.hosts.iter().all(named) && covered && sealed_ports == ports {
        Ok(())
    } else {
        Err(Code::SecretBindingMismatch.into())
    }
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
