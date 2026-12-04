//! `POST /v1/vault/rotate-org` (plan 104 slice 25, step 11): a new org key, every data key of the
//! org re-wrapped under it.
//!
//! A rotation is one read and one write per data key, one after the other on one blocking
//! thread, and it makes every other replica load the org's key again. So the route works inside
//! a time budget and says whether it finished, and the vault holds an org to one rotation at a
//! time and one per 5 minutes (`bma_managed::Limits::rotate_interval_secs`):
//!
//! ```text
//! { "rewrapped": 40, "unreadable": 0, "complete": false }
//! ```
//!
//! `complete: false`: the budget ran out with data keys left under the old key, which stays
//! beside the new one, so everything opens. The same call again goes on at once. A call while a
//! rotation runs, or inside the 5 minutes after one ended, is refused `X_HELPER_BUSY`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_managed::ManagedVault;
use serde_json::json;

use super::wire::OrgBody;
use crate::http::AppState;

/// How long one `rotate-org` works before it answers what it did.
pub const BUDGET: Duration = Duration::from_secs(20);

/// `POST /v1/vault/rotate-org`: `{ rewrapped, unreadable, complete }`.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: OrgBody| {
        let started = Instant::now();
        let report = vault.rotate_org_while(input.org, &|| started.elapsed() < BUDGET)?;
        Ok(json!({
            "rewrapped": report.rewrapped,
            "unreadable": report.unreadable,
            "complete": report.complete,
        }))
    };
    super::run(&state, "vault_rotate_org", body, work).await
}
