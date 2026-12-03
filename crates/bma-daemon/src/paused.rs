//! An enrolment's pause (`105/14`): in memory, and in `<state>/<slug>/paused` so a restart stays
//! paused. The file is written under a lock of its own, with whatever the memory says when its
//! turn comes, so the file always ends as the memory says and a later resume is never undone.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bma_types::Code;

use crate::state::pause;

/// One enrolment's pause.
pub(crate) struct Paused {
    state: PathBuf,
    now: Arc<Mutex<Option<String>>>,
    file: Arc<Mutex<()>>,
}

impl Paused {
    /// The pause stored under `state`.
    pub(crate) fn read(state: &Path) -> Self {
        Self {
            state: state.to_path_buf(),
            now: Arc::new(Mutex::new(pause::read(state))),
            file: Arc::new(Mutex::new(())),
        }
    }

    /// The pause id, if any.
    pub(crate) fn get(&self) -> Option<String> {
        self.now.lock().ok().and_then(|now| now.clone())
    }

    /// Writes `next` to the file, then to memory: on a refusal nothing changed. Blocks on the
    /// disk. `true` when it changed.
    pub(crate) fn store(&self, next: Option<String>) -> Result<bool, Code> {
        let _file = self.file.lock().map_err(|_| Code::HelperBusy)?;
        pause::write(&self.state, next.as_deref()).map_err(|_| Code::HelperBusy)?;
        let mut now = self.now.lock().map_err(|_| Code::HelperBusy)?;
        let changed = *now != next;
        *now = next;
        Ok(changed)
    }

    /// Sets `next` in memory at once (`true` when it changed) and writes the file on the
    /// blocking pool; the handle resolves once it is written.
    pub(crate) fn set_now(
        &self,
        next: Option<String>,
    ) -> Result<(bool, tokio::task::JoinHandle<Result<(), Code>>), Code> {
        let changed = {
            let mut now = self.now.lock().map_err(|_| Code::HelperBusy)?;
            let changed = *now != next;
            *now = next;
            changed
        };
        let (state, now, file) = (
            self.state.clone(),
            Arc::clone(&self.now),
            Arc::clone(&self.file),
        );
        let stored = tokio::task::spawn_blocking(move || {
            let _file = file.lock().map_err(|_| Code::HelperBusy)?;
            let current = now.lock().map_err(|_| Code::HelperBusy)?.clone();
            pause::write(&state, current.as_deref()).map_err(|_| Code::HelperBusy)
        });
        Ok((changed, stored))
    }
}
