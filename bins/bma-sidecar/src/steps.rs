//! Slice 19's routes: `POST /v1/exec/batch` (steps for this executor), `POST /v1/cancel` (stop one
//! actor's or grant's work), `POST /v1/drain` (close a scope's pooled connections), and the pool
//! gauges on `/metrics`.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_broker::pool::{DrainScope, Snapshot};
use bma_exec::batch;
use bma_exec::pools::PoolsSnapshot;
use bma_exec::work::Cancel;
use bma_types::{Code, ConnectionId, ItemId, OrgId};
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;

use crate::http::{ApiError, AppState, json, read_body};
use crate::metrics::{NO_KIND, OK};
use crate::routes::{counted, parse};

/// `POST /v1/exec/batch`: `ExecBatch` in, `BatchResult` out. A body that is not an `ExecBatch` v1
/// is 400; a `v` other than 1 is a `BatchResult` with `X_HELPER_UNSUPPORTED`.
pub async fn exec_batch(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let bytes = match read_body(body, state.body_timeout).await {
        Ok(bytes) => bytes,
        Err(error) => return counted(&state, "exec_batch", NO_KIND, started, error),
    };
    let result = match batch::parse(&bytes) {
        Ok(parsed) => batch::run(&state.exec, parsed).await,
        Err((id, refusal)) if refusal.code == Code::HelperUnsupported => {
            batch::refused(&id, &refusal)
        }
        Err((_, refusal)) => {
            let error = ApiError::invalid(refusal.cause.unwrap_or_else(|| "syntax".into()));
            return counted(&state, "exec_batch", NO_KIND, started, error);
        }
    };
    let code = result.code.map_or(OK, Code::as_str);
    state
        .metrics
        .observe("exec_batch", NO_KIND, code, started.elapsed());
    json(StatusCode::OK, &result)
}

/// `POST /v1/cancel`: `{ org, actor | grant }`. Answers `{ cancelled }`, the calls stopped.
pub async fn cancel(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let input: Cancel = match parse(&state, body).await {
        Ok(input) => input,
        Err(error) => return counted(&state, "cancel", NO_KIND, started, error),
    };
    match state.exec.cancel(&input) {
        Ok(cancelled) => {
            state
                .metrics
                .observe("cancel", NO_KIND, OK, started.elapsed());
            json(StatusCode::OK, &json!({ "cancelled": cancelled }))
        }
        Err(_) => counted(
            &state,
            "cancel",
            NO_KIND,
            started,
            ApiError::invalid("cancel"),
        ),
    }
}

/// `POST /v1/drain`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainBody {
    org: OrgId,
    #[serde(default)]
    connection: Option<ConnectionId>,
    #[serde(default)]
    item_ids: Vec<ItemId>,
}

/// `POST /v1/drain`: closes the pooled connections of an org, narrowed to a connection and to
/// items when given; busy ones close on release, and calls still running after 5 s are stopped.
/// Answers `{ in_use, stopped }` once done.
pub async fn drain(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let started = Instant::now();
    let input: DrainBody = match parse(&state, body).await {
        Ok(input) => input,
        Err(error) => return counted(&state, "drain", NO_KIND, started, error),
    };
    let scope = DrainScope {
        org: Some(input.org),
        connection: input.connection,
        items: input.item_ids,
    };
    let report = state.exec.drain(&scope).await;
    state
        .metrics
        .observe("drain", NO_KIND, OK, started.elapsed());
    json(
        StatusCode::OK,
        &json!({ "in_use": report.in_use, "stopped": report.stopped }),
    )
}

/// The pools' gauges and counters, by pool name only.
#[must_use]
pub fn pool_metrics(pools: &PoolsSnapshot) -> String {
    let mut out = String::new();
    let each: [(&str, &Snapshot); 3] = [
        ("http", &pools.http),
        ("sql", &pools.sql),
        ("mcp", &pools.mcp),
    ];
    for (pool, s) in each {
        for (name, value) in [
            ("in_use", s.in_use as u64),
            ("idle", s.idle as u64),
            ("waiting", s.waiting as u64),
            ("acquire_timeouts", s.acquire_timeouts),
            ("opened", s.opened),
            ("closed_idle", s.closed_idle),
            ("closed_life", s.closed_life),
            ("closed_drain", s.closed_drain),
            ("closed_broken", s.closed_broken),
            ("closed_ceiling", s.closed_ceiling),
        ] {
            let _ = writeln!(out, "bma_sidecar_pool_{name}{{pool=\"{pool}\"}} {value}");
        }
    }
    let _ = writeln!(
        out,
        "# TYPE bma_sidecar_breakers_opened_total counter\nbma_sidecar_breakers_opened_total {}",
        pools.breakers_opened
    );
    out
}
