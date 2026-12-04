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
//! budget ran out, a key object was written while it was being deleted (an org key rotation
//! re-wrapped it, so it is still there), or (for a list) a secret after the first failed: the
//! caller sends the rest again, and reads the refusal then if it is still there. Every step is idempotent, so sending
//! more than the rest is harmless.
//!
//! The budget is asked before every unit of work, down to one delete, so a secret or an org
//! with a great many key objects does not outlast it: a secret whose deletes were cut short is
//! destroyed already (nothing opens it), is not counted in `processed`, and is finished by the
//! same call again.
//!
//! For an org, `next` goes back as `after`. It only says where the tombstoning goes on: it is
//! the caller's string when it comes back, and the vault concludes nothing from it. The org's
//! keys are deleted only by a call that itself walked every pointer of the org from the first
//! and found each one destroyed (`bma_managed`, `destroy.rs`), inside a budget of its own
//! ([`DELETE_BUDGET`]), so a call answers within [`BUDGET`] plus one key store call.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bma_managed::{ManagedVault, OrgBudget};
use bma_types::{Code, ItemId, OrgId};
use serde::Serialize;

use super::wire::DestroyBody;
use crate::http::AppState;

/// The most secrets one `destroy` names.
pub const DESTROY_MAX: usize = 1000;
/// How long one `destroy` works before it answers what it did.
pub const BUDGET: Duration = Duration::from_secs(20);
/// The part of [`BUDGET`] an org deletion keeps for deleting key objects, counted from when its
/// tombstoning is through. The tombstoning has the rest.
pub const DELETE_BUDGET: Duration = Duration::from_secs(8);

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
        match vault.destroy_while(org, *secret, in_time) {
            Ok((was_active, done)) => {
                destroyed += u64::from(was_active);
                if !done {
                    // Destroyed, its key objects not all deleted: sent again, it is finished.
                    break;
                }
            }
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

/// Destroys the org `org`, going on from `after`, for as long as its two budgets say:
/// tombstoning until [`BUDGET`] less [`DELETE_BUDGET`] has passed, then deleting key objects for
/// [`DELETE_BUDGET`] counted from the first delete. `elapsed` is the time since the call began.
///
/// # Errors
///
/// The vault's refusal.
pub fn destroy_org(
    vault: &ManagedVault,
    org: OrgId,
    after: Option<&str>,
    elapsed: &dyn Fn() -> Duration,
) -> Result<Destroyed, Code> {
    let tombstoning = || elapsed() < BUDGET - DELETE_BUDGET;
    let deleting_since = std::cell::Cell::new(None::<Duration>);
    let deleting = || {
        let now = elapsed();
        let since = deleting_since.get().unwrap_or(now);
        deleting_since.set(Some(since));
        now.saturating_sub(since) < DELETE_BUDGET
    };
    let budget = OrgBudget {
        tombstone: &tombstoning,
        delete: &deleting,
    };
    let done = vault.destroy_org(org, after, budget)?;
    Ok(Destroyed {
        destroyed: done.destroyed,
        processed: done.secrets,
        complete: done.next.is_none(),
        next: done.next,
    })
}

/// `POST /v1/vault/destroy`.
pub async fn route(State(state): State<Arc<AppState>>, body: Body) -> Response {
    let work = |vault: &ManagedVault, input: DestroyBody| {
        let started = Instant::now();
        let in_time = || started.elapsed() < BUDGET;
        match (input.secrets, input.org_deleted, input.after) {
            (None, true, after) => {
                destroy_org(vault, input.org, after.as_deref(), &|| started.elapsed())
            }
            (Some(secrets), false, None) => destroy_listed(vault, input.org, &secrets, &in_time),
            _ => Err(Code::BrokerRequestInvalid),
        }
    };
    super::run(&state, "vault_destroy", body, work).await
}
