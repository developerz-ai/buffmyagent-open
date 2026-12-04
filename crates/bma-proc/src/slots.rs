//! [`Slots`]: how many runs this helper holds at once (default 2, a local setting from 1 to 32),
//! and per project, with a queue that is fair by owner.
//!
//! When a slot frees, the waiting request goes first whose owner holds the fewest slots now
//! (ties: the one that waited longest), among those whose project is under its own cap. So one
//! owner queueing many runs cannot starve another's first one. A full queue
//! ([`MAX_WAITING`]) or [`Slots::try_acquire`] on a full helper is [`Code::HelperRunLimit`].
//! A [`Slot`] frees on drop; a waiter that gives up leaves the queue.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use bma_types::Code;
use tokio::sync::oneshot;

/// The default cap per helper.
pub const DEFAULT_PER_HELPER: u32 = 2;
/// The largest cap a person may set.
pub const MAX_PER_HELPER: u32 = 32;
/// Requests that may wait at once.
pub const MAX_WAITING: usize = 64;

/// The caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotLimits {
    /// Runs at once on this helper, 1 to 32.
    pub per_helper: u32,
    /// Runs at once per project, 1 to `per_helper`.
    pub per_project: u32,
}

impl Default for SlotLimits {
    fn default() -> Self {
        Self {
            per_helper: DEFAULT_PER_HELPER,
            per_project: DEFAULT_PER_HELPER,
        }
    }
}

struct Waiter {
    id: u64,
    owner: String,
    project: String,
    tx: oneshot::Sender<Slot>,
}

#[derive(Default)]
struct State {
    active: u32,
    by_owner: HashMap<String, u32>,
    by_project: HashMap<String, u32>,
    queue: Vec<Waiter>,
    next: u64,
}

/// The slots of one helper.
#[derive(Clone)]
pub struct Slots {
    limits: SlotLimits,
    state: Arc<Mutex<State>>,
}

/// One held slot; frees on drop.
pub struct Slot {
    owner: String,
    project: String,
    slots: Slots,
    armed: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let slots = self.slots.clone();
        if let Ok(mut state) = slots.lock() {
            release(&mut state, &self.owner, &self.project);
            slots.dispatch(&mut state);
        }
    }
}

fn dec(map: &mut HashMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}

fn release(state: &mut State, owner: &str, project: &str) {
    state.active = state.active.saturating_sub(1);
    dec(&mut state.by_owner, owner);
    dec(&mut state.by_project, project);
}

impl Slots {
    /// Slots under `limits`. A cap out of range is [`Code::HelperRunLimit`].
    pub fn new(limits: SlotLimits) -> Result<Self, Code> {
        let helper = (1..=MAX_PER_HELPER).contains(&limits.per_helper);
        let project = (1..=limits.per_helper).contains(&limits.per_project);
        if !helper || !project {
            return Err(Code::HelperRunLimit);
        }
        Ok(Self {
            limits,
            state: Arc::new(Mutex::new(State::default())),
        })
    }

    /// Runs holding a slot now.
    #[must_use]
    pub fn active(&self) -> u32 {
        self.lock().map_or(0, |state| state.active)
    }

    /// A slot now, or [`Code::HelperRunLimit`].
    pub fn try_acquire(&self, owner: &str, project: &str) -> Result<Slot, Code> {
        let mut state = self.lock()?;
        // Every free slot an eligible waiter could take was handed out when it freed, so a slot
        // that fits now is one no waiter can use.
        if !self.fits(&state, project) {
            return Err(Code::HelperRunLimit);
        }
        Ok(self.grant(&mut state, owner, project))
    }

    /// A slot, waiting in the fair queue when none is free.
    pub async fn acquire(&self, owner: &str, project: &str) -> Result<Slot, Code> {
        let (id, rx) = {
            let mut state = self.lock()?;
            if self.fits(&state, project) {
                return Ok(self.grant(&mut state, owner, project));
            }
            if state.queue.len() >= MAX_WAITING {
                return Err(Code::HelperRunLimit);
            }
            let (tx, rx) = oneshot::channel();
            state.next += 1;
            let id = state.next;
            state.queue.push(Waiter {
                id,
                owner: owner.to_owned(),
                project: project.to_owned(),
                tx,
            });
            (id, rx)
        };
        // Leaves the queue if this future is dropped while waiting. A slot granted at the same
        // moment sits in the channel and frees when the channel drops.
        let _leave = Leave { slots: self, id };
        rx.await.map_err(|_| Code::HelperRunLimit)
    }

    fn fits(&self, state: &State, project: &str) -> bool {
        state.active < self.limits.per_helper
            && state.by_project.get(project).copied().unwrap_or(0) < self.limits.per_project
    }

    fn grant(&self, state: &mut State, owner: &str, project: &str) -> Slot {
        state.active += 1;
        *state.by_owner.entry(owner.to_owned()).or_default() += 1;
        *state.by_project.entry(project.to_owned()).or_default() += 1;
        Slot {
            owner: owner.to_owned(),
            project: project.to_owned(),
            slots: self.clone(),
            armed: true,
        }
    }

    /// Hands free slots to the fairest eligible waiters.
    fn dispatch(&self, state: &mut State) {
        loop {
            let pick = state
                .queue
                .iter()
                .enumerate()
                .filter(|(_, waiter)| self.fits(state, &waiter.project))
                .min_by_key(|(_, waiter)| {
                    (
                        state.by_owner.get(&waiter.owner).copied().unwrap_or(0),
                        waiter.id,
                    )
                })
                .map(|(index, _)| index);
            let Some(index) = pick else {
                return;
            };
            let waiter = state.queue.remove(index);
            let slot = self.grant(state, &waiter.owner, &waiter.project);
            if let Err(mut slot) = waiter.tx.send(slot) {
                // The waiter is gone: take the slot back here (the lock is held, so its drop
                // must not) and try the next one.
                release(state, &slot.owner, &slot.project);
                slot.armed = false;
            }
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, Code> {
        self.state.lock().map_err(|_| Code::HelperRunLimit)
    }
}

struct Leave<'a> {
    slots: &'a Slots,
    id: u64,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.slots.lock() {
            state.queue.retain(|waiter| waiter.id != self.id);
        }
    }
}
