//! [`RunTree`]: which run delegated to which, so a stop cascades (slice step 6).
//!
//! The scope ceiling of a delegate is the cloud's job (107 mints its token). This only links the
//! processes: stopping a run stops its delegates and theirs. The contract numbers (`ASSUMPTION`,
//! published): delegation at most [`MAX_DEPTH`] levels below a root, at most [`MAX_FAN_OUT`]
//! delegates per run. A run is registered before its process starts, so a refused level never
//! starts anything.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use bma_types::Code;

use crate::spawn::Child;
use crate::stop::{StopMode, Stopped};

/// Levels of delegation below a root run.
pub const MAX_DEPTH: usize = 2;
/// Delegates of one run.
pub const MAX_FAN_OUT: usize = 10;

struct Node {
    parent: Option<String>,
    depth: usize,
    children: Vec<String>,
    child: Option<Arc<Child>>,
    stopping: bool,
}

/// The runs of one helper and their delegation links.
#[derive(Default)]
pub struct RunTree {
    nodes: Mutex<HashMap<String, Node>>,
}

impl RunTree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `run`, a root when `parent` is `None`. Before its process starts.
    ///
    /// # Errors
    ///
    /// [`Code::HelperRunLimit`] for a level past [`MAX_DEPTH`], a parent with [`MAX_FAN_OUT`]
    /// live delegates, or a parent that is stopping; [`Code::HelperBusy`] for a run id already
    /// registered or a parent this helper does not hold.
    pub fn register(&self, run: &str, parent: Option<&str>) -> Result<(), Code> {
        let mut nodes = self.nodes()?;
        if nodes.contains_key(run) {
            return Err(Code::HelperBusy);
        }
        let depth = match parent {
            None => 0,
            Some(parent) => {
                let node = nodes.get(parent).ok_or(Code::HelperBusy)?;
                if node.stopping || node.depth + 1 > MAX_DEPTH || node.children.len() >= MAX_FAN_OUT
                {
                    return Err(Code::HelperRunLimit);
                }
                node.depth + 1
            }
        };
        if let Some(parent) = parent.and_then(|parent| nodes.get_mut(parent)) {
            parent.children.push(run.to_owned());
        }
        nodes.insert(
            run.to_owned(),
            Node {
                parent: parent.map(str::to_owned),
                depth,
                children: Vec::new(),
                child: None,
                stopping: false,
            },
        );
        Ok(())
    }

    /// Links `run`'s started process. Set once.
    ///
    /// # Errors
    ///
    /// [`Code::HelperRunLimit`] when `run` is stopping (a stop of it or of a run above it began
    /// between `register` and here): every process of `child` is killed before the answer, so
    /// nothing runs unsupervised after the stop. [`Code::HelperBusy`] for a run not registered
    /// or already attached.
    pub fn attach(&self, run: &str, child: Arc<Child>) -> Result<(), Code> {
        let mut nodes = self.nodes()?;
        let node = nodes.get_mut(run).ok_or(Code::HelperBusy)?;
        if node.child.is_some() {
            return Err(Code::HelperBusy);
        }
        if node.stopping {
            drop(nodes);
            child.kill_now();
            return Err(Code::HelperRunLimit);
        }
        node.child = Some(child);
        Ok(())
    }

    /// Forgets `run` once it ended and has no delegates left; its parent's fan-out frees.
    /// `false` while delegates remain (they are still linked, so a stop of the parent reaches
    /// them).
    pub fn remove(&self, run: &str) -> bool {
        let Ok(mut nodes) = self.nodes() else {
            return false;
        };
        if nodes.get(run).is_none_or(|node| !node.children.is_empty()) {
            return false;
        }
        let parent = nodes.remove(run).and_then(|node| node.parent);
        if let Some(parent) = parent.and_then(|parent| nodes.get_mut(&parent)) {
            parent.children.retain(|child| child != run);
        }
        true
    }

    /// Stops `run` and every delegate below it, all at once. The counts add up; a survivor in
    /// any of them is a survivor of the whole. No new delegate registers below a stopping run.
    pub async fn stop_tree(&self, run: &str, mode: StopMode) -> Result<Stopped, Code> {
        let children = {
            let mut nodes = self.nodes()?;
            if !nodes.contains_key(run) {
                return Err(Code::HelperBusy);
            }
            let mut ids = vec![run.to_owned()];
            let mut index = 0;
            while let Some(id) = ids.get(index).cloned() {
                if let Some(node) = nodes.get_mut(&id) {
                    node.stopping = true;
                    ids.extend(node.children.iter().cloned());
                }
                index += 1;
            }
            ids.iter()
                .filter_map(|id| nodes.get(id)?.child.clone())
                .collect::<Vec<_>>()
        };
        let tasks: Vec<_> = children
            .into_iter()
            .map(|child| tokio::spawn(async move { child.stop(mode).await }))
            .collect();
        let mut total = Stopped::default();
        for task in tasks {
            let one = task.await.unwrap_or(Stopped {
                stopped: 0,
                survivors: 1,
            });
            total.stopped = total.stopped.saturating_add(one.stopped);
            total.survivors = total.survivors.saturating_add(one.survivors);
        }
        Ok(total)
    }

    /// The runs registered now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes().map_or(0, |nodes| nodes.len())
    }

    /// No run is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn nodes(&self) -> Result<MutexGuard<'_, HashMap<String, Node>>, Code> {
        self.nodes.lock().map_err(|_| Code::HelperBusy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_and_fan_out_hold_before_anything_starts() {
        let tree = RunTree::new();
        tree.register("root", None).unwrap();
        tree.register("d1", Some("root")).unwrap();
        tree.register("g1", Some("d1")).unwrap();
        assert_eq!(tree.register("g2", Some("g1")), Err(Code::HelperRunLimit));
        assert_eq!(tree.register("x", Some("nowhere")), Err(Code::HelperBusy));
        assert_eq!(tree.register("d1", Some("root")), Err(Code::HelperBusy));
        for n in 2..=MAX_FAN_OUT {
            tree.register(&format!("d{n}"), Some("root")).unwrap();
        }
        assert_eq!(
            tree.register("d11", Some("root")),
            Err(Code::HelperRunLimit)
        );
        assert!(!tree.remove("d1"), "a run with a delegate stays linked");
        assert!(tree.remove("g1"));
        assert!(tree.remove("d1"));
        tree.register("d11", Some("root")).unwrap();
    }
}
