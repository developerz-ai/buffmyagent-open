//! [`Http`]: how the Google adapter sends a request. The production [`BrokerHttp`] is
//! `bma-broker`'s client bound to exactly the four Google hosts the adapter needs; a test scripts
//! its own. The adapter never formats a bearer: it hands an [`AccessToken`] and the broker injects
//! it.

use std::fmt;
use std::time::{Duration, SystemTime};

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Credential, HostPattern, Injection, Limits, LimitsInput, Mode,
    Scope, SecretBytes,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use subtle::ConstantTimeEq;
use tokio::runtime::Handle;
use zeroize::Zeroizing;

use crate::error::KeyError;

/// The hosts the adapter calls, and nothing else.
pub const GOOGLE_HOSTS: [&str; 4] = [
    "sts.googleapis.com",
    "iamcredentials.googleapis.com",
    "cloudkms.googleapis.com",
    "storage.googleapis.com",
];

/// How long one request may take.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(20);

/// A Google access token. `Debug` prints a placeholder, the bytes are zeroed on drop, and only
/// the broker writes it into a request.
#[derive(Clone)]
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    pub(crate) fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// A copy the broker injects as `authorization: Bearer` and scrubs from the answer.
    #[must_use]
    pub fn secret(&self) -> SecretBytes {
        SecretBytes::new(self.0.as_bytes().to_vec())
    }

    /// Whether this is `value`, in constant time. For tests.
    #[must_use]
    pub fn is(&self, value: &str) -> bool {
        self.0.as_bytes().ct_eq(value.as_bytes()).into()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

/// One request.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    /// `GET`, `POST` or `DELETE`.
    pub method: Method,
    /// The absolute `https` URL.
    pub url: String,
    /// The body's media type, if it has a body.
    pub content_type: Option<&'static str>,
    /// The body.
    pub body: Vec<u8>,
    /// The bearer the broker injects.
    pub bearer: Option<AccessToken>,
}

/// One answer: the status and the whole body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// Sends a request. A transport failure is [`KeyError::Unavailable`]; any status is an answer.
pub trait Http: Send + Sync {
    /// Sends `request` and reads the whole answer.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError>;
}

/// The production [`Http`]: `bma-broker`'s client, bound to [`GOOGLE_HOSTS`] on port 443.
///
/// [`Http::send`] blocks on `handle`. Call it off the async worker threads (from
/// `tokio::task::spawn_blocking` or a plain thread): blocking a worker thread on its own runtime
/// panics inside tokio.
pub struct BrokerHttp {
    broker: Broker,
    handle: Handle,
    binding: Binding,
    scope: Scope,
}

impl BrokerHttp {
    /// Calls through `broker`, on the runtime behind `handle`.
    pub fn new(broker: Broker, handle: Handle) -> Result<Self, KeyError> {
        let hosts = GOOGLE_HOSTS
            .iter()
            .map(|host| HostPattern::parse(host).map_err(|_| KeyError::Invalid))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            broker,
            handle,
            binding: Binding::new(hosts, vec![443], false),
            scope: Scope {
                methods: vec![Method::GET, Method::POST, Method::DELETE],
                path_prefixes: Vec::new(),
                mode: Mode::Write,
            },
        })
    }
}

impl Http for BrokerHttp {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError> {
        let url = BoundUrl::parse(&request.url).map_err(|_| KeyError::Invalid)?;
        self.binding.check(&url).map_err(|_| KeyError::Invalid)?;
        let secret = request.bearer.as_ref().map(AccessToken::secret);
        let injection = Injection::Bearer;
        let headers = request
            .content_type
            .map(|media| vec![("content-type".to_owned(), media.to_owned())])
            .unwrap_or_default();
        let call = Call {
            method: request.method,
            url,
            headers,
            body: Bytes::from(request.body),
            binding: &self.binding,
            scope: &self.scope,
            credential: secret.as_ref().map(|secret| Credential {
                injection: &injection,
                secret,
            }),
            approval: false,
            gate_matched: false,
            limits: Limits::from(LimitsInput {
                deadline_ms: Some(REQUEST_DEADLINE.as_millis() as u64),
                ..LimitsInput::default()
            }),
            session_tainted: false,
            time: SystemTime::now(),
        };
        self.handle.block_on(async {
            let fetched = self.broker.fetch(call).await.map_err(|r| refused(r.code))?;
            let status = fetched.status;
            let body = fetched
                .body
                .collect()
                .await
                .map_err(|_| KeyError::Unavailable)?;
            Ok(HttpResponse {
                status,
                body: body.to_vec(),
            })
        })
    }
}

/// A broker refusal: one about the request itself (host, port, method, path) is
/// [`KeyError::Invalid`]; the network's (names, dial, TLS, time) is [`KeyError::Unavailable`].
fn refused(code: Code) -> KeyError {
    match code {
        Code::HostNotBound
        | Code::HostUrlInvalid
        | Code::HostMethodNotAllowed
        | Code::HostPathNotAllowed
        | Code::HostRedirectUnbound => KeyError::Invalid,
        _ => KeyError::Unavailable,
    }
}

/// The error a failed status means. 401 is handled before this (one token refresh).
#[must_use]
pub fn failure(status: u16) -> KeyError {
    match status {
        400 | 404 => KeyError::Invalid,
        401 | 403 => KeyError::Denied,
        409 | 412 => KeyError::Conflict,
        _ => KeyError::Unavailable,
    }
}
