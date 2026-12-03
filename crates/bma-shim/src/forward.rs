//! [`Forwarder`]: one client message, one `POST /mcp` (slice steps 2, 3, 5 and 8).
//!
//! The line goes upstream byte for byte, with `Accept: application/json` and the headers the
//! transport mirrors from the body (`MCP-Protocol-Version`, and `Mcp-Method` and `Mcp-Name` for a
//! modern request). The answer comes back as one line carrying the client's own id bytes. A
//! notification is answered 202 and writes nothing. `tools/list` is cached for 60 s: the six-tool
//! surface is constant, so no list-changed notice is needed.

use std::sync::{Arc, Mutex};

use bma_types::Code;
use bytes::Bytes;
use http::Method;
use serde_json::value::RawValue;

use crate::app::{App, MCP_PATH};
use crate::cache::ToolsCache;
use crate::rpc::{self, Request, codes};
use crate::signed_out;
use crate::token::{Credentials, Token};

/// What the shim writes for one message.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// One line to the client.
    Line(String),
    /// Nothing: a notification, or a response to the server.
    Nothing,
    /// One line, then the shim exits 0: the first tool call while signed out (slice step 5).
    LineThenExit(String),
}

/// Forwards messages to one app with one source of tokens.
pub struct Forwarder {
    app: App,
    credentials: Arc<dyn Credentials>,
    cache: ToolsCache,
    /// The version `initialize` settled, sent on every later legacy request.
    negotiated: Mutex<Option<String>>,
}

impl Forwarder {
    /// A forwarder for `app` with `credentials`.
    pub fn new(app: App, credentials: Arc<dyn Credentials>) -> Self {
        Self {
            app,
            credentials,
            cache: ToolsCache::new(),
            negotiated: Mutex::new(None),
        }
    }

    /// Answers one request.
    pub async fn request(&self, line: Vec<u8>, request: &Request) -> Reply {
        let token = match self.credentials.current().await {
            Ok(Some(token)) => token,
            Ok(None) => {
                return signed_out::answer(request, signed_out::SIGN_IN, Code::HelperSignedOut);
            }
            Err(Code::HelperKeystoreUnavailable) => {
                // The keystore is locked or gone: answer as signed out, and say why.
                let code = Code::HelperKeystoreUnavailable;
                tracing::warn!(%code, "no sign-in could be read; answering signed out");
                return signed_out::answer(request, &signed_out::unreadable(code), code);
            }
            // A refresh that failed for any other reason (network, the hub): the sign-in stands.
            Err(code) => return Reply::Line(refused(Some(&request.id), code)),
        };
        if request.method == "tools/list"
            && let Some(result) = self.cache.get(request.params.get()).await
        {
            return Reply::Line(rpc::result_line(&request.id, &result));
        }
        let headers = self.headers(request);
        let body = Bytes::from(line);
        let answer = match self.post(&token, &headers, &body).await {
            Ok(Posted::Answer(answer)) => answer,
            Ok(Posted::Unauthorized) => match self.credentials.refreshed(&token).await {
                Ok(Some(fresh)) => match self.post(&fresh, &headers, &body).await {
                    Ok(Posted::Answer(answer)) => answer,
                    Ok(Posted::Unauthorized) => return signed_out::refused_twice(request),
                    Err(code) => return Reply::Line(refused(Some(&request.id), code)),
                },
                Ok(None) => return signed_out::refused_twice(request),
                Err(code) => return Reply::Line(refused(Some(&request.id), code)),
            },
            Err(code) => return Reply::Line(refused(Some(&request.id), code)),
        };
        let Some(line) = rpc::with_id(&answer.body, &request.id) else {
            tracing::warn!(status = answer.status, "upstream answer is not JSON-RPC");
            return Reply::Line(rpc::error_line(
                Some(&request.id),
                codes::INTERNAL_ERROR,
                &format!(
                    "the hub answered HTTP {} with no JSON-RPC body",
                    answer.status
                ),
                Some(Code::HostUnreachable),
            ));
        };
        if answer.status == 200 {
            self.remember(request, &answer.body).await;
        }
        Reply::Line(line)
    }

    /// Forwards a notification or a response. Nothing comes back to the client.
    pub async fn one_way(&self, line: Vec<u8>, method: Option<&str>) -> Reply {
        let token = match self.credentials.current().await {
            Ok(Some(token)) => token,
            Ok(None) | Err(_) => return Reply::Nothing,
        };
        let mut headers = vec![];
        if let Some(version) = self.negotiated_version() {
            headers.push(("mcp-protocol-version".to_owned(), version));
        }
        match self.post(&token, &headers, &Bytes::from(line)).await {
            Ok(Posted::Answer(answer)) if answer.status == 202 => {}
            Ok(Posted::Answer(answer)) => {
                tracing::debug!(status = answer.status, method, "one-way message answered");
            }
            Ok(Posted::Unauthorized) => tracing::debug!(method, "one-way message refused: 401"),
            Err(code) => tracing::debug!(%code, method, "one-way message not delivered"),
        }
        Reply::Nothing
    }

    async fn post(
        &self,
        token: &Token,
        headers: &[(String, String)],
        body: &Bytes,
    ) -> Result<Posted, Code> {
        let mut all = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
        ];
        all.extend_from_slice(headers);
        let url = self.app.url(MCP_PATH)?;
        let answer = self
            .app
            .send(Method::POST, url, all, body.clone(), Some(token))
            .await?;
        Ok(if answer.status == 401 {
            Posted::Unauthorized
        } else {
            Posted::Answer(answer)
        })
    }

    /// The transport headers a request mirrors from its body.
    fn headers(&self, request: &Request) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if let Some(version) = &request.meta_version {
            headers.push(("mcp-protocol-version".to_owned(), version.clone()));
            headers.push(("mcp-method".to_owned(), request.method.clone()));
            if let Some(name) = &request.name {
                headers.push(("mcp-name".to_owned(), encode_header(name)));
            }
        } else if request.method != "initialize"
            && let Some(version) = self.negotiated_version()
        {
            headers.push(("mcp-protocol-version".to_owned(), version));
        }
        headers
    }

    fn negotiated_version(&self) -> Option<String> {
        self.negotiated.lock().ok().and_then(|held| held.clone())
    }

    async fn remember(&self, request: &Request, body: &[u8]) {
        match request.method.as_str() {
            "initialize" => {
                let version = rpc::result_of(body)
                    .and_then(|result| serde_json::from_str::<Initialized>(result.get()).ok())
                    .map(|result| result.protocol_version);
                if let (Some(version), Ok(mut held)) = (version, self.negotiated.lock()) {
                    *held = Some(version);
                }
            }
            "tools/list" => {
                if let Some(result) = rpc::result_of(body) {
                    self.cache.put(request.params.get(), result).await;
                }
            }
            _ => {}
        }
    }
}

enum Posted {
    Answer(crate::app::Answer),
    Unauthorized,
}

#[derive(serde::Deserialize)]
struct Initialized {
    #[serde(rename = "protocolVersion")]
    protocol_version: String,
}

/// A transport refusal as a JSON-RPC error naming our code.
pub fn refused(id: Option<&RawValue>, code: Code) -> String {
    rpc::error_line(
        id,
        codes::INTERNAL_ERROR,
        &format!("the hub could not be reached: {code}"),
        Some(code),
    )
}

/// `Mcp-Name`: printable ASCII as is, anything else as `=?base64?<utf-8 base64>?=`.
#[must_use]
pub fn encode_header(value: &str) -> String {
    use base64::Engine as _;
    let printable = value.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if printable && !value.starts_with("=?") {
        value.to_owned()
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
        format!("=?base64?{encoded}?=")
    }
}

#[cfg(test)]
mod tests {
    use super::encode_header;

    #[test]
    fn a_name_header_is_ascii_or_the_base64_sentinel() {
        assert_eq!(encode_header("hub.whoami"), "hub.whoami");
        assert_eq!(encode_header("é"), "=?base64?w6k=?=");
        assert_eq!(encode_header("=?x"), "=?base64?PT94?=");
        assert_eq!(encode_header("a\nb"), "=?base64?YQpi?=");
    }
}
