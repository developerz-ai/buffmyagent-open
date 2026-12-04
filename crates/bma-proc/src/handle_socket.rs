//! Run handles on the local socket: starting a run with its handle, on slice 08's
//! [`RunHandles`] (nothing of that contract is written twice here).
//!
//! [`spawn_with_handle`] keeps the order the gate needs: `issue` before the process exists (the
//! handle goes in the run's environment as `BMA_RUN_HANDLE`), `attach` with the run's session and
//! group as soon as it started (the trampoline made it a session leader), and `end` when the
//! returned [`HandleLease`] drops. A failed spawn or attach ends the handle and leaves no process.
//! The daemon admits the handle only from a process inside that session, of its own user.

use std::sync::Arc;

use bma_shim::RunHandles;
use bma_types::Code;

use crate::spawn::{Child, CommandSpec, Spawner};
use crate::stop::StopMode;

/// Ends a run's handle when dropped: after that, the handle is refused everywhere.
pub struct HandleLease {
    run: String,
    handles: Arc<RunHandles>,
}

impl HandleLease {
    /// The run this lease covers.
    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }
}

impl Drop for HandleLease {
    fn drop(&mut self) {
        self.handles.end(&self.run);
    }
}

/// Starts run `run` with a fresh handle in its environment and attaches its tree to `handles`.
///
/// # Errors
///
/// What [`Spawner::spawn`] refuses, or [`Code::HelperRunHandleRefused`] when the tree could not
/// be attached (the run is killed before this returns).
pub async fn spawn_with_handle(
    spawner: &Spawner,
    handles: &Arc<RunHandles>,
    run: &str,
    mut spec: CommandSpec,
) -> Result<(Child, HandleLease), Code> {
    let handle = handles.issue(run)?;
    let lease = HandleLease {
        run: run.to_owned(),
        handles: handles.clone(),
    };
    spec.env.run_handle(handle.reveal())?;
    drop(handle);
    let child = spawner.spawn(run, spec)?;
    if let Err(code) = handles.attach(run, child.tree()) {
        let _ = child.stop(StopMode::Kill).await;
        return Err(code);
    }
    Ok((child, lease))
}
