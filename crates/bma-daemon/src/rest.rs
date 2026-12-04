//! [`Rest`]: the control plane's REST routes for helpers, through `bma-broker`'s client with a
//! binding of exactly the app's host and port, HTTPS only, the bundled roots, no redirect to
//! another host. The paths are `/v1/helpers/*` (enrolment and token mint, `105/04`) and
//! `/v1/helper/*` (pulls with the `bmh_` token, `107/13`); nothing else is in scope.
//!
//! A signed call carries `X-BMA-Signature` (`bma_pairing::signed`); a pull carries the token as
//! bearer, injected by the broker and scrubbed from everything it returns. The shim's `App` has
//! the same shape but a scope of `/mcp` and `/oauth` only, so this is its sibling, not a copy.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Credential, Direct, HickoryResolve, HostPattern, Injection,
    Limits, LimitsInput, Mode, Scope,
};
use bma_pairing::wire;
use bma_shim::Token;
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use serde::Deserialize;

use crate::net::Net;

/// How long one REST call may take.
pub const DEADLINE: Duration = Duration::from_secs(30);

/// The path prefixes in scope.
const PREFIXES: [&str; 2] = ["/v1/helpers/", "/v1/helper/"];

/// The control plane's REST side, for one origin.
#[derive(Clone)]
pub struct Rest {
    root: BoundUrl,
    broker: Arc<Broker>,
    binding: Arc<Binding>,
    scope: Arc<Scope>,
}

#[derive(Deserialize)]
struct Refused {
    code: Code,
}

impl Rest {
    /// The app at `origin` (`https://host[:port]`).
    ///
    /// # Errors
    ///
    /// `X_HOST_URL_INVALID` or `X_HOST_SCHEME` for anything but an https origin, `X_HOST_DNS`
    /// when the system's resolver cannot be read, `X_HOST_TLS`.
    pub fn new(origin: &str, net: &Net) -> Result<Self, Code> {
        let broker = Broker {
            resolver: Arc::new(HickoryResolve::from_system()?),
            connect: Arc::new(Direct),
            trust: net.trust()?,
            profile: net.app_profile(),
        };
        let root = BoundUrl::parse(origin)?;
        if root.path() != "/" || root.query().is_some() {
            return Err(Code::HostUrlInvalid);
        }
        let host = HostPattern::parse(&root.host().to_string())?;
        let binding = Binding::new(vec![host], vec![root.port()], net.app_private());
        let scope = Scope {
            methods: vec![Method::GET, Method::POST],
            path_prefixes: PREFIXES.map(str::to_owned).to_vec(),
            mode: Mode::Write,
        };
        Ok(Self {
            root,
            broker: Arc::new(broker),
            binding: Arc::new(binding),
            scope: Arc::new(scope),
        })
    }

    /// A signed call built by `bma-pairing` (enrolment, token mint). Answers the 2xx body.
    ///
    /// # Errors
    ///
    /// The broker's refusal, or the app's `code` for a refused call.
    pub async fn signed(&self, call: &wire::Call) -> Result<Bytes, Code> {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        if let Some((name, value)) = &call.signature {
            headers.push(((*name).to_owned(), value.clone()));
        }
        let body = Bytes::from(call.body.clone());
        self.send(Method::POST, call.path, headers, body, None)
            .await
    }

    /// A pull or a write with the `bmh_` token, `path` under `/v1/helper/`.
    ///
    /// # Errors
    ///
    /// The broker's refusal, or the app's `code`.
    pub async fn with_token(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        token: &Token,
    ) -> Result<Bytes, Code> {
        let headers = match body {
            Some(_) => vec![("content-type".to_owned(), "application/json".to_owned())],
            None => Vec::new(),
        };
        self.send(method, path, headers, body.unwrap_or_default(), Some(token))
            .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: Vec<(String, String)>,
        body: Bytes,
        bearer: Option<&Token>,
    ) -> Result<Bytes, Code> {
        let url = self.root.join(path)?;
        self.binding.check(&url)?;
        let secret = bearer.map(Token::secret);
        let injection = Injection::Bearer;
        let limits = Limits::from(LimitsInput {
            deadline_ms: Some(DEADLINE.as_millis() as u64),
            ..LimitsInput::default()
        });
        let call = Call {
            method,
            url,
            headers,
            body,
            binding: &self.binding,
            scope: &self.scope,
            credential: secret.as_ref().map(|secret| Credential {
                injection: &injection,
                secret,
            }),
            approval: false,
            plan: None,
            gate_matched: false,
            limits,
            session_tainted: false,
            time: SystemTime::now(),
        };
        let fetched = self
            .broker
            .fetch(call)
            .await
            .map_err(|refusal| refusal.code)?;
        let status = fetched.status;
        let body = fetched.body.collect().await?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        if let Ok(refused) = serde_json::from_slice::<Refused>(&body) {
            return Err(refused.code);
        }
        Err(match status {
            401 | 403 => Code::HelperRevoked,
            500.. => Code::HelperOffline,
            _ => Code::HelperEnrolmentInvalid,
        })
    }
}
