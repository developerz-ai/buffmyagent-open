//! OAuth 2.1 against the app's authorization server (slice step 4): authorization code with PKCE
//! (S256), a loopback redirect, refresh tokens that rotate. The client is public. It is the client
//! ID metadata document the app serves for this program when the server takes metadata documents
//! (`client_id_metadata_document_supported`), else one registered dynamically (RFC 7591) for the
//! sign-in, else there is no way in. The id is kept with the grant: refresh and revoke reuse it.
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
    /// Dynamic registration, when published.
    pub registration: Option<String>,
    /// The server takes client ID metadata documents.
    pub metadata_documents: bool,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    client_id_metadata_document_supported: bool,
}

#[derive(Deserialize)]
struct Refused {
    #[serde(default)]
    error: String,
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
    pub(crate) app: App,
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

    /// The URL of the metadata document the app serves for this program.
    #[must_use]
    pub fn document_client_id(&self) -> String {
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
            .chain(metadata.registration_endpoint.as_ref())
        {
            self.app.published(endpoint)?;
        }
        Ok(Endpoints {
            authorization: metadata.authorization_endpoint,
            token: metadata.token_endpoint,
            revocation: metadata.revocation_endpoint,
            registration: metadata.registration_endpoint,
            metadata_documents: metadata.client_id_metadata_document_supported,
        })
    }

    /// The browser URL for one attempt.
    #[must_use]
    pub fn authorize_url(
        &self,
        endpoints: &Endpoints,
        client_id: &str,
        attempt: &Attempt,
        redirect: &str,
    ) -> String {
        let scope = AGENT_SCOPES.join(" ");
        let query = form(&[
            ("response_type", "code"),
            ("client_id", client_id),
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
        client_id: &str,
        attempt: &Attempt,
        code: &str,
        redirect: &str,
    ) -> Result<Grant, Code> {
        let body = form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("client_id", client_id),
            ("code_verifier", &attempt.verifier),
            ("resource", &self.resource()),
        ]);
        self.token_call(endpoints, body)
            .await?
            .ok_or(Code::HelperSignInFailed)
    }

    /// Spends `refresh` for a new grant. `Ok(None)`: the server answered `invalid_grant` (revoked,
    /// expired, or already spent), and the person signs in again. Any other refusal is an error
    /// and leaves the sign-in as it is.
    pub async fn refresh(
        &self,
        endpoints: &Endpoints,
        client_id: &str,
        refresh: &Token,
    ) -> Result<Option<Grant>, Code> {
        let body = form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.reveal()),
            ("client_id", client_id),
            ("resource", &self.resource()),
        ]);
        self.token_call(endpoints, body).await
    }

    /// Revokes `refresh` (RFC 7009). Anything but a 200 is [`Code::HelperSignInFailed`], and no
    /// published endpoint is [`Code::HelperUnsupported`]: either way the grant may still be live.
    pub async fn revoke(
        &self,
        endpoints: &Endpoints,
        client_id: &str,
        refresh: &Token,
    ) -> Result<(), Code> {
        let Some(endpoint) = &endpoints.revocation else {
            return Err(Code::HelperUnsupported);
        };
        let body = form(&[
            ("token", refresh.reveal()),
            ("token_type_hint", "refresh_token"),
            ("client_id", client_id),
        ]);
        let url = self.app.published(endpoint)?;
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
        if answer.status == 200 {
            Ok(())
        } else {
            Err(Code::HelperSignInFailed)
        }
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
            let refused: Option<Refused> = serde_json::from_slice(&answer.body).ok();
            return match refused {
                Some(refused) if refused.error == "invalid_grant" => Ok(None),
                _ => Err(Code::HelperSignInFailed),
            };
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
