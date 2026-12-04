//! [`Commands`]: the runner commands of one enrolment (`npm ci`, `uv pip install`, `docker pull`)
//! running now, each tagged with the project and run of the request that started it ([`Tag`]),
//! and what a cancel stopped since the last kill. A kill stops and counts the commands in its
//! scope, those a cancel already stopped included, so none is lost from its answer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bma_capability::{KillScope, Stopped};
use bma_proc::{Child, StopMode};

/// The project and run of the request a command serves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tag {
    /// The project's UUID, for a call.
    pub project: Option<String>,
    /// The run's UUID, when the request came from one.
    pub run: Option<String>,
}

impl Tag {
    fn within(&self, scope: &KillScope) -> bool {
        match scope {
            KillScope::All => true,
            KillScope::Project(project) => self.project.as_ref() == Some(project),
            KillScope::Runs(runs) => self.run.as_ref().is_some_and(|run| runs.contains(run)),
        }
    }
}

/// What a cancel stopped and no kill has counted yet; the oldest go past this many.
const CANCELLED_KEPT: usize = 256;

/// The runner commands of one enrolment.
#[derive(Default)]
pub struct Commands {
    live: Mutex<HashMap<u64, (Arc<Child>, Tag)>>,
    cancelled: Mutex<Vec<(Tag, Stopped)>>,
    next: AtomicU64,
}

fn add(total: &mut Stopped, one: Stopped) {
    total.stopped = total.stopped.saturating_add(one.stopped);
    total.survivors = total.survivors.saturating_add(one.survivors);
}

impl Commands {
    pub(crate) fn hold(&self, child: &Arc<Child>, tag: Tag) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut live) = self.live.lock() {
            live.insert(id, (Arc::clone(child), tag));
        }
        id
    }

    pub(crate) fn drop_id(&self, id: u64) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(&id);
        }
    }

    /// A cancel stopped a command of `tag`: kept for the kill that fired it.
    pub(crate) fn cancelled(&self, tag: Tag, stopped: Stopped) {
        if let Ok(mut kept) = self.cancelled.lock() {
            kept.push((tag, stopped));
            let over = kept.len().saturating_sub(CANCELLED_KEPT);
            kept.drain(..over);
        }
    }

    /// Kills every command of `scope` running now, by group, and counts them with those of
    /// `scope` a cancel stopped since: what the kernel still shows is a survivor.
    pub async fn stop_scope(&self, scope: &KillScope) -> Stopped {
        let children: Vec<Arc<Child>> = self
            .live
            .lock()
            .map(|live| {
                live.values()
                    .filter(|(_, tag)| tag.within(scope))
                    .map(|(child, _)| Arc::clone(child))
                    .collect()
            })
            .unwrap_or_default();
        let mut total = Stopped::default();
        for child in children {
            add(&mut total, child.stop(StopMode::Kill).await);
        }
        if let Ok(mut kept) = self.cancelled.lock() {
            kept.retain(|(tag, stopped)| {
                let ours = tag.within(scope);
                if ours {
                    add(&mut total, *stopped);
                }
                !ours
            });
        }
        total
    }
}
