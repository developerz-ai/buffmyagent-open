//! The `client_id` of one sign-in: the client ID metadata document the app serves for this
//! program, else a client registered dynamically (RFC 7591) for this sign-in's redirect.

use bma_types::Code;
use bytes::Bytes;
use http::Method;
use serde::Deserialize;

use crate::oauth::{AGENT_SCOPES, Endpoints, OAuth};

#[derive(Deserialize)]
struct Registered {
    client_id: String,
}

impl OAuth {
    /// The `client_id` for a sign-in that comes back to `redirect`: the metadata document, else
    /// a registration, else [`Code::HelperSignInFailed`].
    pub async fn client_for(&self, endpoints: &Endpoints, redirect: &str) -> Result<String, Code> {
        if endpoints.metadata_documents {
            return Ok(self.document_client_id());
        }
        let endpoint = endpoints
            .registration
            .as_ref()
            .ok_or(Code::HelperSignInFailed)?;
        let body = serde_json::json!({
            "client_name": "BuffMyAgent CLI",
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": AGENT_SCOPES.join(" "),
        });
        let headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
        ];
        let url = self.app.published(endpoint)?;
        let answer = self
            .app
            .send(
                Method::POST,
                url,
                headers,
                Bytes::from(body.to_string()),
                None,
            )
            .await?;
        if answer.status != 200 && answer.status != 201 {
            return Err(Code::HelperSignInFailed);
        }
        let registered: Registered =
            serde_json::from_slice(&answer.body).map_err(|_| Code::HelperSignInFailed)?;
        Ok(registered.client_id)
    }
}
