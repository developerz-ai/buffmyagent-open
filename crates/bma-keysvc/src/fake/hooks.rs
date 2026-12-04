//! TEST HOOKS of the fake: call counters and failure injection. Compiled always, because the
//! red-team crate drives them from outside. They belong to one instance and are never on disk.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard};

use crate::error::KeyError;

/// A [`KeyService`](crate::KeyService) method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// `wrap`.
    Wrap,
    /// `unwrap`.
    Unwrap,
    /// `current_root`.
    CurrentRoot,
    /// `get`.
    Get,
    /// `get_if_changed`.
    GetIfChanged,
    /// `put`.
    Put,
    /// `delete`.
    Delete,
    /// `list`.
    List,
    /// `ready`.
    Ready,
}

#[derive(Default)]
struct State {
    /// Calls per method and key: the object name, the listing prefix, or the additional data of a
    /// wrap or unwrap as text. Failed calls count too.
    calls: HashMap<(Op, String), u64>,
    /// Errors the next calls of a method answer, in order.
    next: HashMap<Op, VecDeque<KeyError>>,
    /// Calls left before every call answers [`KeyError::Unavailable`].
    after: Option<u64>,
    /// The next call of this method waits here until its sender is used or dropped.
    held: Option<(Op, Receiver<()>)>,
}

/// Counters and injected failures. See the module comment.
#[derive(Default)]
pub(crate) struct Hooks(Mutex<State>);

impl Hooks {
    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while the lock was held leaves plain counters: they are still good to read.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counts the call, waits if it is held, then answers an injected failure if one is due.
    pub(crate) fn enter(&self, op: Op, key: &str) -> Result<(), KeyError> {
        let mut state = self.state();
        *state.calls.entry((op, key.to_owned())).or_default() += 1;
        if let Some((_, release)) = state.held.take_if(|(held, _)| *held == op) {
            // Not under the lock: other calls go on, and are counted, while this one waits.
            drop(state);
            let _ = release.recv();
            state = self.state();
        }
        if let Some(error) = state.next.get_mut(&op).and_then(VecDeque::pop_front) {
            return Err(error);
        }
        match &mut state.after {
            Some(0) => Err(KeyError::Unavailable),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Calls of `op` whose key starts with `prefix` (`""` for all).
    pub(crate) fn count(&self, op: Op, prefix: &str) -> u64 {
        let state = self.state();
        state
            .calls
            .iter()
            .filter(|((o, key), _)| *o == op && key.starts_with(prefix))
            .map(|(_, n)| n)
            .sum()
    }

    pub(crate) fn fail_next(&self, op: Op, error: KeyError) {
        self.state().next.entry(op).or_default().push_back(error);
    }

    pub(crate) fn hold_next(&self, op: Op) -> Sender<()> {
        let (release, held) = channel();
        self.state().held = Some((op, held));
        release
    }

    pub(crate) fn fail_after(&self, calls: u64) {
        self.state().after = Some(calls);
    }

    pub(crate) fn heal(&self) {
        let mut state = self.state();
        state.next.clear();
        state.after = None;
    }

    pub(crate) fn reset_counts(&self) {
        self.state().calls.clear();
    }
}
