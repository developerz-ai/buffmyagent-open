//! OAuth 2.1 against the app's authorization server (slice step 4): authorization code with PKCE
//! (S256), a loopback redirect, refresh tokens that rotate. The client is public and identified by
//! the client ID metadata document the app serves for this program; dynamic registration is off.
//!
//! The requested scope is the agent endpoint's and nothing else: [`AGENT_SCOPES`]. An admin scope
//! is never asked for, and a token granted with one is refused.

use bma_types::Code;
use bytes::Bytes;
use http::Method;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::app::{App, CLIENT_METADATA_PATH, MCP_PATH, METADATA_PATH};
use crate::pkce::form;
pub use crate::pkce::{Attempt, random};
use crate::token::Token;

/// The scopes the shim asks for: reading and writing through the agent endpoint.
pub const AGENT_SCOPES: [&str; 2] = ["hub:read", "hub:write"];

/// The endpoints the app publishes, held to its origin.
#[derive(Clone, Debug)]
pub struct Endpoints {
    /// Where the browser goes.
    pub authorization: String,
    /// Where a code or refresh token is exchanged.
    pub token: String,
    /// Where a refresh token is revoked on logout, when published.
    pub revocation: Option<String>,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
}

/// A grant: what the token endpoint answered.
#[derive(Debug)]
pub struct Grant {
    /// The bearer for `/mcp`.
    pub access: Token,
    /// Seconds it lives.
    pub expires_in: u64,
    /// The next refresh token. Every refresh rotates it.
    pub refresh: Token,
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

/// The OAuth client for one app.
#[derive(Clone)]
pub struct OAuth {
    app: App,
}

impl OAuth {
    /// The client for `app`.
    #[must_use]
    pub fn new(app: App) -> Self {
        Self { app }
    }

    /// The app this client signs in to.
    #[must_use]
    pub fn app(&self) -> &App {
        &self.app
    }

    /// The `client_id`: the URL of the metadata document the app serves for this program.
    #[must_use]
    pub fn client_id(&self) -> String {
        format!("{}{CLIENT_METADATA_PATH}", self.app.origin())
    }

    /// The resource every token is bound to (RFC 8707): the agent endpoint.
    #[must_use]
    pub fn resource(&self) -> String {
        format!("{}{MCP_PATH}", self.app.origin())
    }

    /// Reads the server's metadata. The issuer must be this origin and every endpoint on it.
    pub async fn endpoints(&self) -> Result<Endpoints, Code> {
        let url = self.app.url(METADATA_PATH)?;
        let headers = vec![("accept".to_owned(), "application/json".to_owned())];
        let answer = self
            .app
            .send(Method::GET, url, headers, Bytes::new(), None)
            .await?;
        if answer.status != 200 {
            return Err(Code::HelperSignInFailed);
        }
        let metadata: Metadata =
            serde_json::from_slice(&answer.body).map_err(|_| Code::HelperSignInFailed)?;
        if metadata.issuer.trim_end_matches('/') != self.app.origin() {
            return Err(Code::HelperSignInFailed);
        }
        for endpoint in [&metadata.authorization_endpoint, &metadata.token_endpoint]
            .into_iter()
            .chain(metadata.revocation_endpoint.as_ref())
        {
            self.app.published(endpoint)?;
        }
        Ok(Endpoints {
            authorization: metadata.authorization_endpoint,
            token: metadata.token_endpoint,
            revocation: metadata.revocation_endpoint,
        })
    }

    /// The browser URL for one attempt.
    #[must_use]
    pub fn authorize_url(
        &self,
        endpoints: &Endpoints,
        attempt: &Attempt,
        redirect: &str,
    ) -> String {
        let scope = AGENT_SCOPES.join(" ");
        let query = form(&[
            ("response_type", "code"),
            ("client_id", &self.client_id()),
            ("redirect_uri", redirect),
            ("scope", &scope),
            ("state", &attempt.state),
            ("code_challenge", &attempt.challenge()),
            ("code_challenge_method", "S256"),
            ("resource", &self.resource()),
        ]);
        let joiner = if endpoints.authorization.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{joiner}{}", endpoints.authorization, query.as_str())
    }

    /// Exchanges a code from the loopback callback.
    pub async fn exchange(
        &self,
        endpoints: &Endpoints,
        attempt: &Attempt,
        code: &str,
        redirect: &str,
    ) -> Result<Grant, Code> {
        let body = form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("client_id", &self.client_id()),
            ("code_verifier", &attempt.verifier),
            ("resource", &self.resource()),
        ]);
        self.token_call(endpoints, body)
            .await?
            .ok_or(Code::HelperSignInFailed)
    }

    /// Spends `refresh` for a new grant. `Ok(None)`: the server refused it (revoked, expired,
    /// or already spent), and the person signs in again.
    pub async fn refresh(
        &self,
        endpoints: &Endpoints,
        refresh: &Token,
    ) -> Result<Option<Grant>, Code> {
        let body = form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.reveal()),
            ("client_id", &self.client_id()),
            ("resource", &self.resource()),
        ]);
        self.token_call(endpoints, body).await
    }

    /// Revokes `refresh` (RFC 7009), when the server publishes the endpoint. Best effort.
    pub async fn revoke(&self, endpoints: &Endpoints, refresh: &Token) -> Result<(), Code> {
        let Some(endpoint) = &endpoints.revocation else {
            return Ok(());
        };
        let body = form(&[
            ("token", refresh.reveal()),
            ("token_type_hint", "refresh_token"),
            ("client_id", &self.client_id()),
        ]);
        let url = self.app.published(endpoint)?;
        self.app
            .send(
                Method::POST,
                url,
                form_headers(),
                Bytes::from(body.to_string()),
                None,
            )
            .await?;
        Ok(())
    }

    async fn token_call(
        &self,
        endpoints: &Endpoints,
        body: Zeroizing<String>,
    ) -> Result<Option<Grant>, Code> {
        let url = self.app.published(&endpoints.token)?;
        let answer = self
            .app
            .send(
                Method::POST,
                url,
                form_headers(),
                Bytes::from(body.to_string()),
                None,
            )
            .await?;
        if answer.status == 400 || answer.status == 401 {
            return Ok(None);
        }
        if answer.status != 200 {
            return Err(Code::HelperSignInFailed);
        }
        let answer = Zeroizing::new(answer.body.to_vec());
        let parsed: TokenAnswer =
            serde_json::from_slice(&answer).map_err(|_| Code::HelperSignInFailed)?;
        let granted_admin = parsed.scope.as_deref().is_some_and(|scope| {
            scope
                .split(' ')
                .any(|s| !s.is_empty() && !AGENT_SCOPES.contains(&s))
        });
        if !parsed.token_type.eq_ignore_ascii_case("bearer") || granted_admin {
            return Err(Code::HelperSignInFailed);
        }
        let refresh = parsed.refresh_token.ok_or(Code::HelperSignInFailed)?;
        Ok(Some(Grant {
            access: Token::new(parsed.access_token),
            expires_in: parsed.expires_in.unwrap_or(600),
            refresh: Token::new(refresh),
        }))
    }
}

fn form_headers() -> Vec<(String, String)> {
    vec![
        (
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("accept".to_owned(), "application/json".to_owned()),
    ]
}
