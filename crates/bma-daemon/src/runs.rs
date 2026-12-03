//! Headless runs' tokens and handles, for the whole daemon (`105/08` run mode, `107/14`).
//!
//! A run is named by its enrolment's slug and its id together (`<slug>/<run>`): a run id comes
//! from one org's cloud, and another org's cloud naming the same id reaches a different entry.
//!
//! | Call | Who | Does |
//! |---|---|---|
//! | [`Runs::start`] | `107/15`, on `run.start` | keeps the run's token (opened with [`crate::sealed::open_run_token`]), issues the handle for the run's command line |
//! | [`Runs::attach`] | `bma-proc` (`105/11`) once the run's process exists | binds the handle to the run's session |
//! | [`Runs::end`] | on exit or kill | the handle is refused, the shim session closed, the token dropped |
//! | [`Runs::forwarder_for`] | [`crate::ipc`] | the admitted run's forwarder, the token inside it |
//!
//! The token never leaves this process: the shim inside the run sends lines on the local socket
//! and the daemon forwards them with the token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_shim::{App, Fixed, Forwarder, RunHandle, RunHandles};
use bma_types::Code;

use crate::sealed::RunToken;

struct Run {
    app: App,
    token: RunToken,
}

/// Every live run of this daemon.
pub struct Runs {
    handles: RunHandles,
    runs: Mutex<HashMap<String, Run>>,
}

fn key(slug: &str, run: &str) -> String {
    format!("{slug}/{run}")
}

impl Runs {
    /// The registry over `handles` (the daemon's `RunHandles`, its uid and session).
    #[must_use]
    pub fn new(handles: RunHandles) -> Self {
        Self {
            handles,
            runs: Mutex::new(HashMap::new()),
        }
    }

    /// The handles, for the socket's admission check.
    #[must_use]
    pub fn handles(&self) -> &RunHandles {
        &self.handles
    }

    /// Keeps `token` for run `run` of enrolment `slug`, forwarded to `app`, and issues its handle.
    ///
    /// # Errors
    ///
    /// `X_HELPER_RUN_HANDLE_REFUSED` when the run is already started or no handle can be made.
    pub fn start(
        &self,
        slug: &str,
        run: &str,
        app: App,
        token: RunToken,
    ) -> Result<RunHandle, Code> {
        let key = key(slug, run);
        let mut runs = self.runs.lock().map_err(|_| Code::HelperRunHandleRefused)?;
        if runs.contains_key(&key) {
            return Err(Code::HelperRunHandleRefused);
        }
        let handle = self.handles.issue(&key)?;
        runs.insert(key, Run { app, token });
        Ok(handle)
    }

    /// Binds run `run` of `slug` to the session `bma-proc` started it in.
    ///
    /// # Errors
    ///
    /// As `RunHandles::attach`.
    pub fn attach(
        &self,
        slug: &str,
        run: &str,
        tree: bma_shim::run_gate::RunTree,
    ) -> Result<(), Code> {
        self.handles.attach(&key(slug, run), tree)
    }

    /// Ends run `run` of `slug`: its handle is refused from now on and its token dropped.
    pub fn end(&self, slug: &str, run: &str) {
        let key = key(slug, run);
        self.handles.end(&key);
        if let Ok(mut runs) = self.runs.lock() {
            runs.remove(&key);
        }
    }

    /// Ends every run of `slug` (unenroll, kill all).
    pub fn end_all(&self, slug: &str) {
        let prefix = format!("{slug}/");
        let keys: Vec<String> = self
            .runs
            .lock()
            .map(|runs| {
                runs.keys()
                    .filter(|k| k.starts_with(&prefix))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for key in keys {
            self.handles.end(&key);
            if let Ok(mut runs) = self.runs.lock() {
                runs.remove(&key);
            }
        }
    }

    /// The forwarder of an admitted run, named as the handle was issued (`<slug>/<run>`).
    #[must_use]
    pub fn forwarder_for(&self, admitted: &str) -> Option<Arc<Forwarder>> {
        let runs = self.runs.lock().ok()?;
        let run = runs.get(admitted)?;
        let credentials = Arc::new(Fixed::new(Some(run.token.bearer())));
        Some(Arc::new(Forwarder::new(run.app.clone(), credentials)))
    }

    /// Runs alive now.
    #[must_use]
    pub fn count(&self) -> usize {
        self.runs.lock().map_or(0, |runs| runs.len())
    }
}
