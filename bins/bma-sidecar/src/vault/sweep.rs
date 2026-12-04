//! The sweep (plan 104 slice 25, step 4): what no pointer names any more is deleted.
//!
//! - By itself: every replica ticks once a minute, with a random offset. On each tick it drops
//!   the keys past their time from its memory, and the one replica that takes the lease
//!   `locks/sweep` sweeps every org. The lease is kept to its expiry, so the key store is swept
//!   about once a minute however many replicas run.
//! - `POST /v1/vault/sweep { org }` (the keeper job of plan 112): one org, now. `org` is
//!   required: a sweep of every org is the timer's, under its lease, and the app cannot start
//!   more of them.
//!
//! It never deletes the object a pointer names, and running it twice is harmless.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_managed::ManagedVault;
use bma_vault::Random;
use serde_json::json;

use super::wire::SweepBody;
use crate::http::AppState;

/// The pause between two sweeps of one replica, before the offset.
pub const EVERY: Duration = Duration::from_secs(60);
/// The largest random offset added to each pause, in seconds.
pub const JITTER_SECS: u8 = 15;

/// `POST /v1/vault/sweep`: `{ data_keys, token_envelopes, markers }`, what this call deleted.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: SweepBody| {
        let report = vault.sweep(Some(input.org))?;
        Ok(json!({
            "data_keys": report.data_keys,
            "token_envelopes": report.token_envelopes,
            "markers": report.markers,
        }))
    };
    super::run(&state, "vault_sweep", body, work).await
}

/// Ticks once per [`EVERY`] plus an offset drawn from `random`, for as long as it is polled. A
/// tick that fails is logged by its code and tried again at the next turn.
pub async fn every_minute(vault: Arc<ManagedVault>, mut random: Box<dyn Random + Send>) {
    loop {
        let mut offset = [0u8; 1];
        // A random source that fails only costs the offset.
        let _ = random.fill(&mut offset);
        let pause = EVERY + Duration::from_secs(u64::from(offset[0] % (JITTER_SECS + 1)));
        tokio::time::sleep(pause).await;
        let vault = vault.clone();
        let turn = move || vault.sweep_in_turn(EVERY.as_secs());
        match tokio::task::spawn_blocking(turn).await {
            Ok(Ok(Some(report))) => tracing::debug!(
                data_keys = report.data_keys,
                token_envelopes = report.token_envelopes,
                markers = report.markers,
                "vault sweep"
            ),
            Ok(Ok(None)) => tracing::debug!("vault sweep: another replica's turn"),
            Ok(Err(code)) => tracing::warn!(code = code.as_str(), "vault sweep failed"),
            Err(_) => tracing::warn!("vault sweep did not finish"),
        }
    }
}
