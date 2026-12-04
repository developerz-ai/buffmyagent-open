//! [`App`]: the control plane, as the shim reaches it. Every call goes through `bma-broker`'s
//! client with a binding of exactly the app's host and port: HTTPS, the bundled roots, a redirect
//! to any other host refused (slice step 7). No proxy is read from anywhere, so a proxy the person
//! set for the helper's connection traffic (slice 18) never carries the shim's own (step 9).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Credential, Direct, HickoryResolve, HostPattern, Injection,
    Limits, LimitsInput, Mode, Profile, Scope, Trust,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::token::Token;

/// How long one forwarded request may take, end to end: 600 s (slice step 2).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(600);

/// The paths the shim calls on the app. Nothing else is in scope.
pub const MCP_PATH: &str = "/mcp";
/// RFC 8414 metadata, for the authorization and token endpoints.
pub const METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
/// The client ID metadata document the app serves for this program (`103`).
pub const CLIENT_METADATA_PATH: &str = "/oauth/cli-client-metadata.json";
const OAUTH_PREFIX: &str = "/oauth";

/// An answer: status, the allowed headers, and the body, already capped and scrubbed.
#[derive(Debug)]
pub struct Answer {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Bytes,
}

/// The control plane at one origin.
#[derive(Clone)]
pub struct App {
    origin: String,
    root: BoundUrl,
    broker: Arc<Broker>,
    binding: Arc<Binding>,
    scope: Arc<Scope>,
}

impl App {
    /// The app at `origin` (`https://host[:port]`, no path), reached as any helper reaches the
    /// internet: the system's name servers, public addresses only, the bundled roots.
    pub fn new(origin: &str) -> Result<Self, Code> {
        let broker = Broker {
            resolver: Arc::new(HickoryResolve::from_system()?),
            connect: Arc::new(Direct),
            trust: Trust::bundled()?,
            profile: Profile::Helper {
                local_marked: false,
            },
        };
        Self::with_broker(origin, broker, false)
    }

    /// The app at `origin` through `broker`. `allow_private` admits a loopback or private
    /// address, which only a test's broker profile also admits.
    pub fn with_broker(origin: &str, broker: Broker, allow_private: bool) -> Result<Self, Code> {
        let root = BoundUrl::parse(origin)?;
        if root.path() != "/" || root.query().is_some() {
            return Err(Code::HostUrlInvalid);
        }
        let host = HostPattern::parse(&root.host().to_string())?;
        let binding = Binding::new(vec![host], vec![root.port()], allow_private);
        let scope = Scope {
            methods: vec![Method::GET, Method::POST],
            path_prefixes: [MCP_PATH, METADATA_PATH, OAUTH_PREFIX]
                .map(str::to_owned)
                .to_vec(),
            mode: Mode::Write,
        };
        Ok(Self {
            origin: format!("https://{}", root.authority()),
            root,
            broker: Arc::new(broker),
            binding: Arc::new(binding),
            scope: Arc::new(scope),
        })
    }

    /// `https://host`, with the port when it is not 443: the keystore name and the issuer.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// `path` on this origin. A URL that leaves the origin is [`Code::HostNotBound`].
    pub fn url(&self, path: &str) -> Result<BoundUrl, Code> {
        let url = self.root.join(path)?;
        self.binding.check(&url)?;
        Ok(url)
    }

    /// An absolute URL the app published (an endpoint in its metadata), held to this origin.
    pub fn published(&self, absolute: &str) -> Result<BoundUrl, Code> {
        let url = BoundUrl::parse(absolute)?;
        self.binding.check(&url)?;
        Ok(url)
    }

    /// One request. `bearer` is injected by the broker and scrubbed from the answer.
    pub async fn send(
        &self,
        method: Method,
        url: BoundUrl,
        headers: Vec<(String, String)>,
        body: Bytes,
        bearer: Option<&Token>,
    ) -> Result<Answer, Code> {
        let secret = bearer.map(Token::secret);
        let injection = Injection::Bearer;
        let limits = Limits::from(LimitsInput {
            deadline_ms: Some(REQUEST_DEADLINE.as_millis() as u64),
            idle_ms: Some(120_000),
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
        Ok(Answer { status, body })
    }
}
