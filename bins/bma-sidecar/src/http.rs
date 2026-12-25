//! The router, the layer every `/v1` route sits behind (drain, bearer, then the limits of
//! `limits.rs`), the 40 MiB body limit, the body-read timeout and the error body `{ code, cause }`.
//!
//! Errors of the transport are HTTP statuses: 400 malformed, 401 bearer, 404 no such route or
//! handle, 405 method, 408 a body not read within the timeout, 413 over 40 MiB, 503 draining or
//! busy. An execution outcome is HTTP 200 with `ExecResult.status`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::metrics::NO_KIND;
pub use crate::state::AppState;
use crate::{outcome, routes, steps, vault};
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bma_types::Code;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde::Serialize;

/// The largest request body: 40 MiB.
pub const BODY_MAX: usize = 40 * 1024 * 1024;

/// Every route the contract port serves, with its metrics label. `proto/sidecar.v1.openapi.json`
/// documents exactly these (`tests/contract.rs`).
pub const ROUTES: &[(Method, &str, &str)] = &[
    (Method::GET, "/healthz", "healthz"),
    (Method::GET, "/readyz", "readyz"),
    (Method::POST, "/v1/exec", "exec"),
    (Method::POST, "/v1/exec/batch", "exec_batch"),
    (Method::POST, "/v1/cancel", "cancel"),
    (Method::POST, "/v1/drain", "drain"),
    (Method::POST, "/v1/handles/read", "handles_read"),
    (Method::POST, "/v1/classify/sql", "classify_sql"),
    (Method::POST, "/v1/probe/sql", "probe_sql"),
    (Method::POST, "/v1/oauth/exchange", "oauth_exchange"),
    (Method::POST, "/v1/oauth/refresh", "oauth_refresh"),
    (Method::POST, "/v1/oauth/forget", "oauth_forget"),
    (Method::POST, "/v1/evict", "evict"),
    (Method::GET, "/v1/key", "key"),
    (Method::POST, "/v1/vault/seal", "vault_seal"),
    (Method::POST, "/v1/vault/activate", "vault_activate"),
    (Method::GET, "/v1/vault/active", "vault_active"),
    (Method::POST, "/v1/vault/abandon", "vault_abandon"),
    (Method::POST, "/v1/vault/destroy", "vault_destroy"),
    (Method::POST, "/v1/vault/rotate-org", "vault_rotate_org"),
    (Method::POST, "/v1/vault/regate", "vault_regate"),
    (Method::POST, "/v1/vault/release", "vault_release"),
    (Method::POST, "/v1/vault/sweep", "vault_sweep"),
    (Method::POST, "/v1/vault/display", "vault_display"),
    (Method::POST, "/v1/vault/test", "vault_test"),
];

/// The contract port's router.
pub fn router(state: Arc<AppState>) -> Router {
    let v1 = Router::new()
        .route("/v1/exec", post(routes::exec))
        .route("/v1/exec/batch", post(steps::exec_batch))
        .route("/v1/cancel", post(steps::cancel))
        .route("/v1/drain", post(steps::drain))
        .route("/v1/handles/read", post(routes::handles_read))
        .route("/v1/classify/sql", post(routes::classify_sql))
        .route("/v1/probe/sql", post(outcome::probe_sql))
        .route("/v1/oauth/exchange", post(outcome::oauth_exchange))
        .route("/v1/oauth/refresh", post(outcome::oauth_refresh))
        .route("/v1/oauth/forget", post(outcome::oauth_forget))
        .route("/v1/evict", post(routes::evict))
        .merge(vault::routes())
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

/// The metrics port's router, plain HTTP with no bearer: `GET /metrics` for the scraper, and the
/// two health routes for a prober that has no client certificate (a kubelet).
pub fn metrics_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(routes::metrics))
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .with_state(state)
}

/// Drain first, then the bearer, then the limits' permits, held until the answer, before the
/// handler reads a byte of the body.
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
    } else {
        match state.admission.admit(request.headers()) {
            Ok(admitted) => {
                permit = Some(admitted);
                None
            }
            Err(error) => Some(error),
        }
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
    read_body_within(body, timeout, BODY_MAX, "over 40 MiB").await
}

/// [`read_body`] with a limit of `max` bytes, counted as the body is read: nothing past it is
/// buffered. `over` is the cause of the 413.
///
/// # Errors
///
/// As [`read_body`].
pub async fn read_body_within(
    body: Body,
    timeout: Duration,
    max: usize,
    over: &'static str,
) -> Result<Bytes, ApiError> {
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            Code::BrokerBodyTooLarge,
            over,
        )
    };
    let read = tokio::time::timeout(timeout, Limited::new(body, max).collect());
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
