//! `POST /v1/vault/destroy` (plan 104 slice 25, step 10): a list of secrets, or a whole org.
//!
//! A destroy is a few key store calls per secret, one after the other on one blocking thread. A
//! thousand of them against a slow key service outlast any caller, whose retries then pile up.
//! So the route works inside a time budget and always says what it did:
//!
//! ```text
//! { "destroyed": 12, "processed": 40, "complete": false, "next": null | "<opaque>" }
//! ```
//!
//! `processed` is how many secrets this call went through (for a list: the first that many of
//! `secrets`), `destroyed` how many of those had an active version. `complete: false` means the
//! budget ran out, or (for a list) a secret after the first failed: the caller sends the rest
//! again, and reads the refusal then if it is still there. For an org, `next` goes back as
//! `after`, and the org's key is deleted only by the call that answers `complete: true`. Every
//! step is idempotent, so sending more than the rest is harmless.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_managed::ManagedVault;
use bma_types::{Code, ItemId, OrgId};
use serde::Serialize;

use super::wire::DestroyBody;
use crate::http::AppState;

/// The most secrets one `destroy` names.
pub const DESTROY_MAX: usize = 1000;
/// How long one `destroy` works before it answers what it did.
pub const BUDGET: Duration = Duration::from_secs(20);

/// What one call did.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Destroyed {
    /// Secrets that had an active version.
    pub destroyed: u64,
    /// Secrets this call went through.
    pub processed: u64,
    /// Whether everything asked for is done.
    pub complete: bool,
    /// For an org that is not complete: the `after` of the next call.
    pub next: Option<String>,
}

/// Destroys the first of `secrets` for as long as `in_time` says, and at least one.
///
/// # Errors
///
/// The vault's refusal when the first secret fails. A later failure ends the call with what was
/// done before it.
pub fn destroy_listed(
    vault: &ManagedVault,
    org: OrgId,
    secrets: &[ItemId],
    in_time: &dyn Fn() -> bool,
) -> Result<Destroyed, Code> {
    let (mut destroyed, mut processed) = (0u64, 0usize);
    for secret in secrets {
        if processed > 0 && !in_time() {
            break;
        }
        match vault.destroy(org, *secret) {
            Ok(was_active) => destroyed += u64::from(was_active),
            Err(code) if processed == 0 => return Err(code),
            Err(_) => break,
        }
        processed += 1;
    }
    Ok(Destroyed {
        destroyed,
        processed: processed as u64,
        complete: processed == secrets.len(),
        next: None,
    })
}

/// `POST /v1/vault/destroy`.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: DestroyBody| {
        let started = Instant::now();
        let in_time = || started.elapsed() < BUDGET;
        match (input.secrets, input.org_deleted, input.after) {
            (None, true, after) => {
                let done = vault.destroy_org(input.org, after.as_deref(), &in_time)?;
                Ok(Destroyed {
                    destroyed: done.destroyed,
                    processed: done.secrets,
                    complete: done.next.is_none(),
                    next: done.next,
                })
            }
            (Some(secrets), false, None) if secrets.len() <= DESTROY_MAX => {
                destroy_listed(vault, input.org, &secrets, &in_time)
            }
            _ => Err(Code::BrokerRequestInvalid),
        }
    };
    super::run(&state, "vault_destroy", body, work).await
}
