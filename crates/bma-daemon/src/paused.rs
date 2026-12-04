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
    /// disk. `true` when it changed. Decided on the pause as it is now: see [`Paused::store_from`].
    pub(crate) fn store(&self, next: Option<String>) -> Result<bool, Code> {
        self.store_from(self.get(), next)
    }

    /// As [`Paused::store`], for a caller that decided on the pause `seen`: when the memory no
    /// longer holds it (a kill paused again meanwhile, [`Paused::set_now`]), nothing is changed
    /// and the answer is `X_HELPER_BUSY`, so a resume never undoes a kill that already answered
    /// paused. Memory is compared and set under the file's lock; a later `set_now` rewrites the
    /// file as its memory says.
    pub(crate) fn store_from(
        &self,
        seen: Option<String>,
        next: Option<String>,
    ) -> Result<bool, Code> {
        let _file = self.file.lock().map_err(|_| Code::HelperBusy)?;
        if self.get() != seen {
            return Err(Code::HelperBusy);
        }
        pause::write(&self.state, next.as_deref()).map_err(|_| Code::HelperBusy)?;
        let mut now = self.now.lock().map_err(|_| Code::HelperBusy)?;
        if *now != seen {
            // Paused again while the file was written: put the file back as memory says.
            let current = now.clone();
            drop(now);
            pause::write(&self.state, current.as_deref()).map_err(|_| Code::HelperBusy)?;
            return Err(Code::HelperBusy);
        }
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn dir() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/b");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new()
            .prefix("pause-")
            .tempdir_in(root)
            .unwrap()
    }

    #[tokio::test]
    async fn a_resume_decided_before_a_kill_never_undoes_it() {
        let dir = dir();
        let paused = Paused::read(dir.path());
        paused.store(Some("first".into())).unwrap();
        // A local resume reads the pause it clears; a cloud kill pauses again before it writes.
        let seen = paused.get();
        let (changed, written) = paused.set_now(Some("kill".into())).unwrap();
        assert!(changed);
        assert_eq!(paused.store_from(seen, None), Err(Code::HelperBusy));
        written.await.unwrap().unwrap();
        assert_eq!(paused.get().as_deref(), Some("kill"));
        assert_eq!(pause::read(dir.path()).as_deref(), Some("kill"));
        // A resume of the pause as it is now goes through.
        assert!(paused.store(None).unwrap());
        assert_eq!(pause::read(dir.path()), None);
    }
}
