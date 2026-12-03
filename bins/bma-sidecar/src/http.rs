//! The router, the layer every `/v1` route sits behind (drain, bearer, then the in-flight
//! limit), the 40 MiB body limit, the body-read timeout and the error body `{ code, cause }`.
//!
//! Errors of the transport are HTTP statuses: 400 malformed, 401 bearer, 404 no such route or
//! handle, 405 method, 408 a body not read within the timeout, 413 over 40 MiB, 503 draining or
//! busy. An execution outcome is HTTP 200 with `ExecResult.status`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bma_exec::Executor;
use bma_types::Code;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::metrics::{Metrics, NO_KIND};
use crate::tokens::AppTokens;
use crate::{outcome, routes};

/// The largest request body: 40 MiB.
pub const BODY_MAX: usize = 40 * 1024 * 1024;

/// How much one replica takes on at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `/v1` calls running at once; past it a call is 503 `X_HELPER_BUSY`.
    pub max_in_flight: usize,
    /// How long a request body may take to arrive; past it the call is 408.
    pub body_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_in_flight: 256,
            body_timeout: Duration::from_secs(30),
        }
    }
}

/// Every route the contract port serves, with its metrics label. `proto/sidecar.v1.openapi.json`
/// documents exactly these (`tests/contract.rs`).
pub const ROUTES: &[(Method, &str, &str)] = &[
    (Method::GET, "/healthz", "healthz"),
    (Method::GET, "/readyz", "readyz"),
    (Method::POST, "/v1/exec", "exec"),
    (Method::POST, "/v1/handles/read", "handles_read"),
    (Method::POST, "/v1/classify/sql", "classify_sql"),
    (Method::POST, "/v1/probe/sql", "probe_sql"),
    (Method::POST, "/v1/oauth/exchange", "oauth_exchange"),
    (Method::POST, "/v1/oauth/refresh", "oauth_refresh"),
    (Method::POST, "/v1/oauth/forget", "oauth_forget"),
    (Method::POST, "/v1/evict", "evict"),
];

/// What every handler shares.
pub struct AppState {
    /// The executor.
    pub exec: Executor,
    /// The app's tokens.
    pub tokens: AppTokens,
    /// Set on SIGTERM: `/readyz` and every `/v1` route answer 503.
    pub draining: AtomicBool,
    /// Counters.
    pub metrics: Metrics,
    /// Permits for `/v1` calls in flight.
    in_flight: Semaphore,
    /// How long a request body may take to arrive.
    pub body_timeout: Duration,
}

impl AppState {
    /// The state over `exec`, accepting `tokens`, with the default [`Limits`].
    #[must_use]
    pub fn new(exec: Executor, tokens: AppTokens) -> Arc<Self> {
        Self::with_limits(exec, tokens, Limits::default())
    }

    /// The state over `exec`, accepting `tokens`, within `limits`.
    #[must_use]
    pub fn with_limits(exec: Executor, tokens: AppTokens, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            exec,
            tokens,
            draining: AtomicBool::new(false),
            metrics: Metrics::default(),
            in_flight: Semaphore::new(limits.max_in_flight),
            body_timeout: limits.body_timeout,
        })
    }

    /// True once draining started.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Starts draining.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }
}

/// The contract port's router.
pub fn router(state: Arc<AppState>) -> Router {
    let v1 = Router::new()
        .route("/v1/exec", post(routes::exec))
        .route("/v1/handles/read", post(routes::handles_read))
        .route("/v1/classify/sql", post(routes::classify_sql))
        .route("/v1/probe/sql", post(outcome::probe_sql))
        .route("/v1/oauth/exchange", post(outcome::oauth_exchange))
        .route("/v1/oauth/refresh", post(outcome::oauth_refresh))
        .route("/v1/oauth/forget", post(outcome::oauth_forget))
        .route("/v1/evict", post(routes::evict))
        .route_layer(middleware::from_fn_with_state(state.clone(), guard));
    Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .merge(v1)
        .fallback(|| async {
            ApiError::new(StatusCode::NOT_FOUND, Code::BrokerRequestInvalid, "route")
        })
        .method_not_allowed_fallback(|| async {
            ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                Code::BrokerRequestInvalid,
                "method",
            )
        })
        .with_state(state)
}

/// The metrics port's router: `GET /metrics`, no bearer (scraped inside the cluster).
pub fn metrics_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(routes::metrics))
        .with_state(state)
}

/// Drain first, then the bearer, then a permit of the in-flight limit, held until the answer,
/// before the handler reads a byte of the body.
async fn guard(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let mut permit = None;
    let refused = if state.is_draining() {
        Some(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Code::BrokerDraining,
            "draining",
        ))
    } else if !bearer(&request).is_some_and(|token| state.tokens.admits(token)) {
        Some(ApiError::new(
            StatusCode::UNAUTHORIZED,
            Code::BrokerUnauthorized,
            "bearer",
        ))
    } else if let Ok(held) = state.in_flight.try_acquire() {
        permit = Some(held);
        None
    } else {
        Some(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Code::HelperBusy,
            "in flight",
        ))
    };
    match refused {
        Some(error) => {
            let route = route_label(request.uri().path());
            state
                .metrics
                .observe(route, NO_KIND, error.code.as_str(), started.elapsed());
            error.into_response()
        }
        None => {
            let answer = next.run(request).await;
            drop(permit);
            answer
        }
    }
}

fn bearer(request: &Request) -> Option<&[u8]> {
    let value = request.headers().get(header::AUTHORIZATION)?.as_bytes();
    value.strip_prefix(b"Bearer ")
}

/// The metrics label of a path: its route's, or `other`.
#[must_use]
pub fn route_label(path: &str) -> &'static str {
    ROUTES
        .iter()
        .find(|(_, route, _)| *route == path)
        .map_or("other", |(_, _, label)| label)
}

/// A transport error: an HTTP status and `{ code, cause }`.
#[derive(Debug)]
pub struct ApiError {
    /// The HTTP status.
    pub status: StatusCode,
    /// The code.
    pub code: Code,
    /// Short text in domain terms. Never a refused input.
    pub cause: String,
}

impl ApiError {
    /// An error with `cause`.
    #[must_use]
    pub fn new(status: StatusCode, code: Code, cause: impl Into<String>) -> Self {
        Self {
            status,
            code,
            cause: cause.into(),
        }
    }

    /// 400 `X_BROKER_REQUEST_INVALID`.
    #[must_use]
    pub fn invalid(cause: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Code::BrokerRequestInvalid, cause)
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: Code,
    cause: &'a str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json(
            self.status,
            &ErrorBody {
                code: self.code,
                cause: &self.cause,
            },
        )
    }
}

/// `value` as a JSON response.
pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut response = (status, bytes).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The whole body, at most [`BODY_MAX`], within `timeout`.
///
/// # Errors
///
/// 413 `X_BROKER_BODY_TOO_LARGE` past the limit, counted as it is read, 408
/// `X_BROKER_REQUEST_INVALID` (cause `timeout`) when it has not all arrived within `timeout`, 400
/// for a body that breaks off.
pub async fn read_body(body: Body, timeout: Duration) -> Result<Bytes, ApiError> {
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            Code::BrokerBodyTooLarge,
            "over 40 MiB",
        )
    };
    let read = tokio::time::timeout(timeout, Limited::new(body, BODY_MAX).collect());
    let Ok(read) = read.await else {
        return Err(ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            Code::BrokerRequestInvalid,
            "timeout",
        ));
    };
    match read {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(error) if error.downcast_ref::<LengthLimitError>().is_some() => Err(too_large()),
        Err(_) => Err(ApiError::invalid("body")),
    }
}
