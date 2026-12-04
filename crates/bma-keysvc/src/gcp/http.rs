//! [`Http`]: how the Google adapter sends a request. The production [`BrokerHttp`] is
//! `bma-broker`'s client bound to exactly the four Google hosts the adapter needs; a test scripts
//! its own. The adapter never formats a bearer: it hands an [`AccessToken`] and the broker injects
//! it.

use std::fmt;
use std::time::{Duration, SystemTime};

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Credential, HostPattern, Injection, Limits, LimitsInput, Mode,
    PreparedScrub, Scope, SecretBytes,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use subtle::ConstantTimeEq;
use tokio::runtime::Handle;
use zeroize::{Zeroize, Zeroizing};

use super::GcpConfig;
use super::config::{Paths, config_valid};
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
/// the broker writes it into a request. It carries what the broker needs to scrub it from an
/// answer, built once when the token is made: every request of the token's hour reuses it.
#[derive(Clone)]
pub struct AccessToken {
    value: Zeroizing<String>,
    scrub: Option<PreparedScrub>,
}

impl AccessToken {
    /// Blocking work in proportion to the token (about 2 ms for 2 KiB): tokens are made on the
    /// blocking pool, where [`Http::send`] runs.
    pub(crate) fn new(value: Zeroizing<String>) -> Self {
        let secret = SecretBytes::new(value.as_bytes().to_vec());
        let scrub = PreparedScrub::new(Credential {
            injection: &Injection::Bearer,
            secret: &secret,
        });
        Self {
            value,
            // A token the broker would refuse is refused by the call that carries it.
            scrub: scrub.ok(),
        }
    }

    /// A copy the broker injects as `authorization: Bearer` and scrubs from the answer.
    #[must_use]
    pub fn secret(&self) -> SecretBytes {
        SecretBytes::new(self.value.as_bytes().to_vec())
    }

    /// Whether this is `value`, in constant time. For tests.
    #[must_use]
    pub fn is(&self, value: &str) -> bool {
        self.value.as_bytes().ct_eq(value.as_bytes()).into()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

/// One request. The body may hold an org key in base64 or the projected service account token:
/// it is wiped on drop, and `Debug` prints only its length. Not `Clone`: a retry builds the
/// request again instead of keeping a copy.
pub struct HttpRequest {
    /// `GET`, `POST` or `DELETE`.
    pub method: Method,
    /// The absolute `https` URL.
    pub url: String,
    /// The body's media type, if it has a body.
    pub content_type: Option<&'static str>,
    /// The body.
    pub body: Zeroizing<Vec<u8>>,
    /// The bearer the broker injects.
    pub bearer: Option<AccessToken>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("content_type", &self.content_type)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("bearer", &self.bearer)
            .finish()
    }
}

/// One answer: the status and the whole body. The body may hold an unwrapped org key (a KMS
/// decrypt answer) or an access token: it is wiped on drop, and `Debug` prints only its length.
#[derive(PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// Sends a request. A transport failure is [`KeyError::Unavailable`]; any status is an answer.
pub trait Http: Send + Sync {
    /// Sends `request` and reads the whole answer.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError>;
}

/// The production [`Http`]: `bma-broker`'s client, bound to [`GOOGLE_HOSTS`] on port 443 and
/// to the paths of one configuration: the bucket, the root key's `encrypt` and `decrypt`, the
/// token exchange and, with impersonation, that one account. Any other path is
/// [`KeyError::Invalid`] and never dialed.
///
/// [`Http::send`] blocks on `handle`. Call it off the async worker threads (from
/// `tokio::task::spawn_blocking` or a plain thread): blocking a worker thread on its own runtime
/// panics inside tokio.
pub struct BrokerHttp {
    broker: Broker,
    handle: Handle,
    binding: Binding,
    scope: Scope,
    paths: Paths,
}

impl BrokerHttp {
    /// Calls through `broker`, on the runtime behind `handle`, for the bucket and key of
    /// `config`. A config [`GcpKeyService::new`](super::GcpKeyService::new) refuses is refused
    /// here too.
    pub fn new(broker: Broker, handle: Handle, config: &GcpConfig) -> Result<Self, KeyError> {
        if !config_valid(config) {
            return Err(KeyError::Invalid);
        }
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
            paths: Paths::new(config),
        })
    }
}

impl Http for BrokerHttp {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError> {
        let url = BoundUrl::parse(&request.url).map_err(|_| KeyError::Invalid)?;
        self.binding.check(&url).map_err(|_| KeyError::Invalid)?;
        if !self.paths.admits(url.path()) {
            return Err(KeyError::Invalid);
        }
        let secret = request.bearer.as_ref().map(AccessToken::secret);
        let scrub = request
            .bearer
            .as_ref()
            .and_then(|token| token.scrub.clone());
        let injection = Injection::Bearer;
        let headers = request
            .content_type
            .map(|media| vec![("content-type".to_owned(), media.to_owned())])
            .unwrap_or_default();
        let call = Call {
            method: request.method,
            url,
            headers,
            // The last reference to drop wipes it: the broker's copies are references to it.
            body: Bytes::from_owner(request.body),
            binding: &self.binding,
            scope: &self.scope,
            credential: secret.as_ref().map(|secret| Credential {
                injection: &injection,
                secret,
            }),
            approval: false,
            plan: None,
            gate_matched: false,
            limits: Limits::from(LimitsInput {
                deadline_ms: Some(REQUEST_DEADLINE.as_millis() as u64),
                ..LimitsInput::default()
            }),
            session_tainted: false,
            time: SystemTime::now(),
        };
        self.handle.block_on(async {
            let fetched = match &scrub {
                Some(scrub) => self.broker.fetch_prepared(call, scrub).await,
                None => self.broker.fetch(call).await,
            };
            let fetched = fetched.map_err(|r| refused(r.code))?;
            let status = fetched.status;
            let collected = fetched
                .body
                .collect()
                .await
                .map_err(|_| KeyError::Unavailable)?;
            Ok(HttpResponse {
                status,
                body: wiped_copy(collected),
            })
        })
    }
}

/// The bytes in a buffer wiped on drop; the original is wiped too when nothing else holds it
/// (the collected body is this call's own).
fn wiped_copy(collected: Bytes) -> Zeroizing<Vec<u8>> {
    let copy = Zeroizing::new(collected.to_vec());
    if let Ok(mut original) = collected.try_into_mut() {
        original.as_mut().zeroize();
    }
    copy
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
