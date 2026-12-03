//! The routes that answer a value or a refusal, [`Outcome`]: `POST /v1/probe/sql` and the
//! OAuth routes. Each is HTTP 200 for an outcome, like `/v1/exec`.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_broker::Refusal;
use bma_exec::{Status, sql};
use bma_types::Code;
use http::StatusCode;
use serde::Serialize;
use serde_json::Value;

use crate::http::{ApiError, AppState, json, read_body};
use crate::metrics::OK;
use crate::routes::{counted, parse};

/// The answer of a route that returns a value or a refusal: `status` as in `ExecResult`, then
/// `result` when `ok`, else `code` and `cause`.
#[derive(Serialize)]
pub struct Outcome {
    /// `ok`, `refused` or `error`.
    pub status: Status,
    /// The refusal code, null when `ok`.
    pub code: Option<Code>,
    /// Short text in domain terms.
    pub cause: Option<String>,
    /// The value, when `ok`.
    pub result: Option<Value>,
}

fn outcome(
    state: &AppState,
    route: &'static str,
    kind: &'static str,
    started: Instant,
    answered: Result<Value, Refusal>,
) -> Response {
    let body = match answered {
        Ok(result) => Outcome {
            status: Status::Ok,
            code: None,
            cause: None,
            result: Some(result),
        },
        Err(refusal) => Outcome {
            status: Status::of(refusal.code),
            code: Some(refusal.code),
            cause: refusal.cause,
            result: None,
        },
    };
    let code = body.code.map_or(OK, Code::as_str);
    state.metrics.observe(route, kind, code, started.elapsed());
    json(StatusCode::OK, &body)
}

/// `POST /v1/probe/sql`: an `ExecRequest` without `request` (a body that carries one is 400).
/// The executor sees it with `request: {}`.
pub async fn probe_sql(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let mut value: Value = match parse(body).await {
        Ok(value) => value,
        Err(error) => return counted(&state, "probe_sql", "sql", started, error),
    };
    let Some(object) = value.as_object_mut().filter(|o| !o.contains_key("request")) else {
        return counted(
            &state,
            "probe_sql",
            "sql",
            started,
            ApiError::invalid("request"),
        );
    };
    object.insert("request".into(), Value::Object(serde_json::Map::new()));
    let request = match serde_json::to_vec(&value).map(|bytes| bma_exec::parse(&bytes)) {
        Ok(Ok(request)) => request,
        Ok(Err((_, refusal))) if refusal.code == Code::HelperUnsupported => {
            return outcome(&state, "probe_sql", "sql", started, Err(refusal));
        }
        Ok(Err((_, refusal))) => {
            let error = ApiError::invalid(refusal.cause.unwrap_or_else(|| "shape".into()));
            return counted(&state, "probe_sql", "sql", started, error);
        }
        Err(_) => {
            return counted(
                &state,
                "probe_sql",
                "sql",
                started,
                ApiError::invalid("body"),
            );
        }
    };
    let answered = sql::probe(&state.exec, &request)
        .await
        .and_then(|report| serde_json::to_value(report).map_err(|_| Code::HelperBusy.into()));
    outcome(&state, "probe_sql", "sql", started, answered)
}

/// The OAuth routes: the body must be a JSON object; its shape is `bma_exec::oauth`'s to judge.
async fn oauth(state: &AppState, route: &'static str, body: Body, which: OAuth) -> Response {
    let started = Instant::now();
    let bytes = match read_body(body).await {
        Ok(bytes) => bytes,
        Err(error) => return counted(state, route, "mcp_http", started, error),
    };
    if !serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v.is_object()) {
        return counted(
            state,
            route,
            "mcp_http",
            started,
            ApiError::invalid("syntax"),
        );
    }
    let exec = &state.exec;
    let answered = match which {
        OAuth::Exchange => bma_exec::oauth::exchange(exec, &bytes).await,
        OAuth::Refresh => bma_exec::oauth::refresh(exec, &bytes).await,
        OAuth::Forget => bma_exec::oauth::forget(exec, &bytes).await,
    };
    outcome(state, route, "mcp_http", started, answered)
}

#[derive(Clone, Copy)]
enum OAuth {
    Exchange,
    Refresh,
    Forget,
}

/// `POST /v1/oauth/exchange`: references only, never a token.
pub async fn oauth_exchange(State(state): State<Arc<AppState>>, body: Body) -> Response {
    oauth(&state, "oauth_exchange", body, OAuth::Exchange).await
}

/// `POST /v1/oauth/refresh`.
pub async fn oauth_refresh(State(state): State<Arc<AppState>>, body: Body) -> Response {
    oauth(&state, "oauth_refresh", body, OAuth::Refresh).await
}

/// `POST /v1/oauth/forget`.
pub async fn oauth_forget(State(state): State<Arc<AppState>>, body: Body) -> Response {
    oauth(&state, "oauth_forget", body, OAuth::Forget).await
}
