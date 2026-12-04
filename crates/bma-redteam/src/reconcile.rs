//! The app's side of activation (104/25 step 4), modelled: its database of envelopes, the steps
//! b and e it runs itself, and the reconcile job that repairs a crash at any step.
//!
//! The database is a follower: a secret has its `current` row and at most one `pending` row
//! beside it. The reconcile job reads `GET /v1/vault/active` for each secret with a pending row
//! and makes the database equal to the pointer:
//!
//! | The pointer names | The job |
//! |---|---|
//! | the pending candidate | calls `activate` again (repeats the deletes a crash may have cut short), promotes |
//! | anything else | `abandon`s the candidate: `active` means an activation won the race, so it activates and promotes; `abandoned` means it never will, so the row is discarded |
//!
//! `abandon` before discarding is what makes the discard safe: without it, an `activate` still
//! in flight could make the discarded candidate the active version.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic)]

use bma_managed::Sealed;
use bma_sidecar::testing::{Sidecar, activate_body};
use bma_vault::managed::ManagedAddress;
use serde_json::json;

use crate::key_store::{names_candidate, pointer};

/// One envelope as the app stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// Its org, secret and version.
    pub at: ManagedAddress,
    /// What the sidecar answered when it was sealed.
    pub sealed: Sealed,
}

/// One secret's rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The row callers use.
    pub current: Option<Stored>,
    /// A sealed candidate waiting for its activation.
    pub pending: Option<Stored>,
}

/// What the reconcile job did to one secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconciled {
    /// The pending row became current.
    Promoted,
    /// The pending row was abandoned and dropped.
    Discarded,
}

/// The app's database: one secret's rows, and every envelope it ever stored (what a backup
/// restored would hand back).
#[derive(Debug, Default)]
pub struct AppDb {
    row: Option<Row>,
    ever: Vec<Stored>,
}

impl AppDb {
    /// Step b: the envelope stored as the pending row beside the current one.
    pub fn store_pending(&mut self, at: ManagedAddress, sealed: &Sealed) {
        let stored = Stored {
            at,
            sealed: sealed.clone(),
        };
        self.ever.push(stored.clone());
        let row = self.row.get_or_insert(Row {
            current: None,
            pending: None,
        });
        row.pending = Some(stored);
    }

    /// Step e: the pending row becomes current.
    ///
    /// # Panics
    ///
    /// Without a pending row.
    pub fn promote(&mut self) {
        let row = self.row.as_mut().expect("a row");
        row.current = Some(row.pending.take().expect("a pending row"));
    }

    /// The secret's rows.
    #[must_use]
    pub fn row(&self) -> Option<&Row> {
        self.row.as_ref()
    }

    /// Every envelope ever stored, oldest first.
    #[must_use]
    pub fn ever(&self) -> &[Stored] {
        &self.ever
    }
}

/// Step c as the app sends it: `{ active }`, or the refusal's code.
///
/// # Panics
///
/// When the route does not answer 200.
pub async fn activate(on: &Sidecar, stored: &Stored) -> Result<bool, String> {
    let body = activate_body(stored.at, &stored.sealed);
    let answer = on.outcome("/v1/vault/activate", &body).await?;
    Ok(answer["active"] == true)
}

/// `POST /v1/vault/abandon` for a stored candidate: `active` or `abandoned`, or the code.
///
/// # Panics
///
/// When the route does not answer 200.
pub async fn abandon(on: &Sidecar, stored: &Stored) -> Result<String, String> {
    let at = stored.at;
    let body = json!({
        "org": at.org, "secret": at.secret, "version": at.version,
        "dk_id": stored.sealed.dk_id.to_hex(),
    });
    let answer = on.outcome("/v1/vault/abandon", &body).await?;
    Ok(answer["result"].as_str().unwrap_or_default().to_owned())
}

/// The reconcile job over `on`. `None` when there was no pending row.
///
/// # Panics
///
/// When a route refuses: the job stops there, as a real job retries on its next turn.
pub async fn reconcile(db: &mut AppDb, on: &Sidecar) -> Option<Reconciled> {
    let pending = db.row.as_ref()?.pending.clone()?;
    let (at, dk_id) = (pending.at, pending.sealed.dk_id.to_hex());
    let read = pointer(on, at.org, at.secret).await;
    let won = names_candidate(read.as_ref(), at.version, &dk_id)
        || abandon(on, &pending).await.expect("abandon answers") == "active";
    if !won {
        db.row.as_mut()?.pending = None;
        return Some(Reconciled::Discarded);
    }
    // Repeats the retirement a crash between the swap and the deletes cut short.
    let again = activate(on, &pending).await.expect("activate answers");
    assert!(again, "the pointer names the candidate, yet activate lost");
    db.promote();
    Some(Reconciled::Promoted)
}
