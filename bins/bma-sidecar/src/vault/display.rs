//! `POST /v1/vault/display` (plan 104 slice 27, point 5): the last 4 characters of each `token`
//! field of 20 characters or more, for a person who manages the connection. The app asserts who
//! asks; the sidecar opens the display envelope only for the active version it was sealed with,
//! and it holds nothing else (`docs/trust.md`, "Sealed credential forms").

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_managed::ManagedVault;
use serde_json::{Map, Value, json};

use super::wire::DisplayBody;
use crate::http::AppState;

/// `POST /v1/vault/display`: `{ fields: { "<name>": "abcd" | null } }`, one member per sealed
/// `token` field; null for one too short to show.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: DisplayBody| {
        let shown = vault.display(&input.address.into(), &input.display_sealed)?;
        let fields: Map<String, Value> = shown
            .into_iter()
            .map(|(name, last)| (name, last.map_or(Value::Null, Value::String)))
            .collect();
        Ok(json!({ "fields": fields }))
    };
    super::run(&state, "vault_display", body, work).await
}
