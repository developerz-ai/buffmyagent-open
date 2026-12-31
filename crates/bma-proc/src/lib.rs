//! Process supervision, run trees, slots and workspaces (`105/11`): the primitives plan 107
//! builds runs on, so nothing about processes, workspaces or run handles is written twice.
//!
//! | Item | Module |
//! |---|---|
//! | [`Spawner::spawn`] a [`CommandSpec`] into a [`Child`]: own session and group, stop ladder, output lines, meter | [`spawn`], [`stop`], [`output`] |
//! | [`Program`]: only a local probe makes one | [`probe`] |
//! | [`ChildEnv`], [`ProxySetting`]: the environment from an allow list | [`env`] |
//! | [`Workspaces`], [`WorkDir`]: a run's directory, only from a local binding | [`workspace`] |
//! | [`RunTree`]: delegation links, `stop_tree` | [`tree`] |
//! | [`Slots`]: caps per helper and project, fair by owner | [`slots`] |
//! | [`spawn_with_handle`]: a run with its slice 08 handle | [`handle_socket`] |
//! | [`Records`]: crash recovery | [`records`] |
//! | [`trampoline`]: the run's first process and its parent for life, the helper under a hidden command | [`trampoline`], [`supervise`] |
//!
//! Review rule: no field of a tunnel frame may reach a spawned program's path, its first argument
//! or its working directory. This crate registers no message type and derives no `Deserialize`
//! on anything that starts a process; [`Program`] and [`WorkDir`] have no public constructor
//! outside [`probe`] and [`workspace`].
//!
//! Windows (job objects) is not built yet: a spawn there is `X_HELPER_UNSUPPORTED`.

#[cfg(unix)]
mod adopt;
#[cfg(unix)]
mod child;
#[cfg(not(unix))]
#[path = "child_unsupported.rs"]
mod child;
pub mod env;
#[cfg(unix)]
mod group;
#[cfg(unix)]
pub mod handle_socket;
#[cfg(unix)]
mod held;
#[cfg(target_os = "linux")]
mod helper_gone;
pub mod output;
pub mod probe;
#[cfg(target_os = "linux")]
mod procfs;
#[cfg(unix)]
mod reaper;
#[cfg(unix)]
mod record_file;
pub mod records;
#[cfg(unix)]
mod signal;
pub mod slots;
pub mod spawn;
pub mod stop;
#[cfg(unix)]
pub mod supervise;
pub mod trampoline;
pub mod tree;
pub mod workspace;

#[cfg(unix)]
pub use adopt::adopt_orphans;
pub use env::{ChildEnv, ProxySetting, RUN_HANDLE_VAR};
#[cfg(unix)]
pub use handle_socket::{HandleLease, spawn_with_handle};
pub use output::{Lines, Output, OutputLimits, Stream};
pub use probe::Program;
pub use records::{Record, Records, Recovered};
pub use slots::{Slot, SlotLimits, Slots};
pub use spawn::{Child, CommandSpec, Exit, Spawner, Stdin};
pub use stop::{Ladder, StopMode, Stopped};
pub use trampoline::Sandbox;
pub use tree::RunTree;
pub use workspace::{Binding, Forbidden, WorkDir, Workspaces};

/// Makes this process the child subreaper: not on this system (owner-blocked).
#[cfg(not(unix))]
#[must_use]
pub fn adopt_orphans() -> bool {
    false
}

// Runs start from local code only: this crate answers no tunnel message.
bma_capability::register!("bma-proc", [], |_scope| {
    Ok(::std::sync::Arc::new(bma_capability::Unsupported))
});
