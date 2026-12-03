//! One store per enrolment, shared by the executor and the capability.
//!
//! The registry builds a capability from a [`Scope`] alone (a plain `fn`), so the store of an
//! enrolment is found by its state directory in a process-wide table of weak references. The
//! daemon calls [`open_for`] with the person's settings before it builds the capabilities, hands
//! the `Arc<Store>` to that enrolment's executor as its `HandleSink`, and the capability built
//! next gets the same store. Whoever holds the last strong reference keeps it alive.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use bma_capability::Scope;
use bma_types::Code;

use crate::settings::{Clock, Settings, SystemClock};
use crate::store::Store;

fn stores() -> &'static Mutex<HashMap<PathBuf, Weak<Store>>> {
    static STORES: OnceLock<Mutex<HashMap<PathBuf, Weak<Store>>>> = OnceLock::new();
    STORES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The open store of `scope`'s enrolment, or a new one with `settings` and `clock`. When a store
/// of that enrolment is already open, it is returned as it is: the first opener's settings hold.
///
/// # Errors
///
/// As [`Store::open`]; `X_HELPER_BUSY` when the table is poisoned.
pub fn open_for(
    scope: &Scope,
    settings: Settings,
    clock: Arc<dyn Clock>,
) -> Result<Arc<Store>, Code> {
    let mut stores = stores().lock().map_err(|_| Code::HelperBusy)?;
    stores.retain(|_, store| store.strong_count() > 0);
    if let Some(live) = stores.get(&scope.dirs.state).and_then(Weak::upgrade)
        && !live.closed()
    {
        return Ok(live);
    }
    let store = Store::open(&scope.dirs.state, settings, clock)?;
    stores.insert(scope.dirs.state.clone(), Arc::downgrade(&store));
    Ok(store)
}

/// [`open_for`] with the default settings and the system clock: what the registry calls.
///
/// # Errors
///
/// As [`open_for`].
pub fn store_for(scope: &Scope) -> Result<Arc<Store>, Code> {
    open_for(scope, Settings::default(), Arc::new(SystemClock))
}
