//! One handler per contract route. Each reads its body under the limit, parses it strictly and
//! counts its answer by route, kind and code.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bma_exec::{ExecResult, HandleOwner, Kind, sql};
use bma_types::{Code, ItemId, OrgId};
use http::{HeaderValue, StatusCode, header};
use serde::Deserialize;

use crate::http::{ApiError, AppState, json, read_body};
use crate::metrics::{NO_KIND, OK};

/// `GET /healthz`: the process answers.
pub async fn healthz() -> Response {
    json(StatusCode::OK, &serde_json::json!({ "status": "ok" }))
}

/// `GET /readyz`: 503 while draining, and while a configured key service does not answer.
pub async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    if state.is_draining() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Code::BrokerDraining,
            "draining",
        )
        .into_response();
    }
    if let Err(code) = state.key_service_ready().await {
        return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code, "key service").into_response();
    }
    json(StatusCode::OK, &serde_json::json!({ "status": "ready" }))
}

/// `GET /metrics` on the metrics port.
pub async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let mut text = state.metrics.render(state.is_draining());
    text.push_str(&crate::steps::pool_metrics(&state.exec.pools().snapshot()));
    if let Some(vault) = &state.vault {
        text.push_str(&crate::vault::metrics_text(vault));
    }
    let mut response = text.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4"),
    );
    response
}

/// `POST /v1/exec`: `ExecRequest` in, `ExecResult` out. A body that is not an `ExecRequest` v1
/// is 400; a `v` other than 1 is an `ExecResult` with `X_HELPER_UNSUPPORTED`, as on a helper.
pub async fn exec(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let bytes = match read_body(body, state.body_timeout).await {
        Ok(bytes) => bytes,
        Err(error) => return counted(&state, "exec", NO_KIND, started, error),
    };
    let request = match bma_exec::parse(&bytes) {
        Ok(request) => request,
        Err((id, refusal)) if refusal.code == Code::HelperUnsupported => {
            return answer(
                &state,
                "exec",
                NO_KIND,
                started,
                &ExecResult::refusal(&id, &refusal),
            );
        }
        Err((_, refusal)) => {
            let error = ApiError::invalid(refusal.cause.unwrap_or_else(|| "syntax".into()));
            return counted(&state, "exec", NO_KIND, started, error);
        }
    };
    let kind = kind_label(request.connection.kind);
    let result = state.exec.run(request).await;
    answer(&state, "exec", kind, started, &result)
}

fn answer(
    state: &AppState,
    route: &'static str,
    kind: &'static str,
    started: Instant,
    result: &ExecResult,
) -> Response {
    let code = result.code.map_or(OK, Code::as_str);
    state.metrics.observe(route, kind, code, started.elapsed());
    json(StatusCode::OK, result)
}

pub(crate) fn counted(
    state: &AppState,
    route: &'static str,
    kind: &'static str,
    started: Instant,
    error: ApiError,
) -> Response {
    let code = error.code.as_str();
    state.metrics.observe(route, kind, code, started.elapsed());
    error.into_response()
}

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Http => "http",
        Kind::Sql => "sql",
        Kind::McpHttp => "mcp_http",
        Kind::S3Presign => "s3_presign",
        Kind::CfPublish => "cf_publish",
        Kind::Imap => "imap",
    }
}

/// `POST /v1/handles/read`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadBody {
    handle: String,
    org: OrgId,
    project: String,
    offset: u64,
    len: u64,
}

/// `POST /v1/handles/read`: the bytes, at most 128 KiB. Another owner's handle reads as unknown.
pub async fn handles_read(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let read: ReadBody = match parse(&state, body).await {
        Ok(read) => read,
        Err(error) => return counted(&state, "handles_read", NO_KIND, started, error),
    };
    // The read carries no run or session (`104/12`): the memory store matches org and project.
    let owner = HandleOwner {
        org: read.org,
        project: read.project,
        session: None,
    };
    let now = state.exec.now();
    let handles = &state.exec.parts().handles;
    match handles.read(&owner, &read.handle, read.offset, read.len, now) {
        Ok(bytes) => {
            state
                .metrics
                .observe("handles_read", NO_KIND, OK, started.elapsed());
            let mut response = bytes.into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            response
        }
        Err(code) => {
            let error = ApiError::new(StatusCode::NOT_FOUND, code, "handle");
            counted(&state, "handles_read", NO_KIND, started, error)
        }
    }
}

/// `POST /v1/classify/sql`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifyBody {
    dialect: bma_exec::message::Dialect,
    sql: String,
    /// The connection's mode: the class answered is the one the executor enforces there.
    #[serde(default)]
    mode: bma_broker::Mode,
}

/// `POST /v1/classify/sql`: `{ class, statement, objects, unbounded, calls_functions,
/// statements, removes, removes_unseen }`, the class a connection of `mode` (default `write`) runs the statement under.
/// Pure.
pub async fn classify_sql(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    match parse::<ClassifyBody>(&state, body).await {
        Ok(input) => {
            let classified = match sql::classify_call(input.dialect, &input.sql, input.mode) {
                Ok(classified) => classified,
                Err(code) => {
                    let error = ApiError::new(StatusCode::BAD_REQUEST, code, "statement");
                    return counted(&state, "classify_sql", "sql", started, error);
                }
            };
            state
                .metrics
                .observe("classify_sql", "sql", OK, started.elapsed());
            json(StatusCode::OK, &classified)
        }
        Err(error) => counted(&state, "classify_sql", "sql", started, error),
    }
}

/// `POST /v1/evict`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvictBody {
    org: OrgId,
    item_ids: Vec<ItemId>,
}

/// `POST /v1/evict`: drops the items' cached values, what the vault remembers of them (their
/// pointers and data keys; security never rests on it) and every handle of the org, and drains the
/// pooled connections opened with those items (slice 19): idle ones at once, busy ones on
/// release, a call still running after 5 s stopped. 204 once done.
pub async fn evict(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    match parse::<EvictBody>(&state, body).await {
        Ok(input) => {
            state.exec.evict(&input.item_ids);
            if let Some(vault) = &state.vault {
                // Memory only: a cache that cannot be locked is read again from the key store.
                let _ = vault.evict(input.org, &input.item_ids);
            }
            state.exec.parts().handles.drop_org(input.org);
            if !input.item_ids.is_empty() {
                let scope = bma_broker::pool::DrainScope {
                    org: Some(input.org),
                    connection: None,
                    items: input.item_ids,
                };
                state.exec.drain(&scope).await;
            }
            state
                .metrics
                .observe("evict", NO_KIND, OK, started.elapsed());
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => counted(&state, "evict", NO_KIND, started, error),
    }
}

/// A body as `T`, strictly. The serde message can quote the input, so only its category goes out.
pub(crate) async fn parse<T: serde::de::DeserializeOwned>(
    state: &AppState,
    body: Body,
) -> Result<T, ApiError> {
    let bytes = read_body(body, state.body_timeout).await?;
    serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::invalid(if error.is_data() { "shape" } else { "syntax" }))
}
