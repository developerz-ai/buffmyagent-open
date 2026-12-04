//! Process hardening of the daemon, before any key is read.
//!
//! | Step | Where | On failure |
//! |---|---|---|
//! | `RLIMIT_CORE` 0: no core file holds a key, a token or a value | unix | refuse to start |
//! | `PR_SET_DUMPABLE` 0: no ptrace by the same user, no `/proc/<pid>/mem`, `environ` or `fd` | Linux | refuse to start |
//! | A panic writes its location only, to stderr and one local log line: never its message, which could quote payload memory | everywhere | - |
//! | Memory locking | everywhere | each secret's own pages, through `bma_broker::SecretBytes` only; nothing process-wide |
//!
//! No `unsafe`: the limit goes through `rustix`.

/// Why the daemon refuses to start.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HardenError {
    /// The core limit could not be set.
    #[error("refusing to start: could not set RLIMIT_CORE to 0")]
    CoreLimit,
    /// The process could not be made not dumpable.
    #[error("refusing to start: could not set PR_SET_DUMPABLE to 0")]
    Dumpable,
}

/// Turns core dumps off, makes the process not dumpable (unless `keep_dumpable`, which only a
/// debug build's end-to-end tests set, to read the daemon's own `/proc` entries), and installs the
/// panic hook.
///
/// # Errors
///
/// [`HardenError::CoreLimit`], [`HardenError::Dumpable`].
pub fn apply(keep_dumpable: bool) -> Result<(), HardenError> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, zero).map_err(|_| HardenError::CoreLimit)?;
    }
    #[cfg(target_os = "linux")]
    if !keep_dumpable {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| HardenError::Dumpable)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = keep_dumpable;
    std::panic::set_hook(Box::new(|info| {
        let place = info
            .location()
            .map(|at| format!("{}:{}", at.file(), at.line()))
            .unwrap_or_else(|| "an unknown place".to_owned());
        eprintln!("buffmyagent: internal error at {place}");
        // The local log's line (`105/14`): the place only. No crash reporter: nothing is sent.
        tracing::error!(target: "bma.panic", at = %place, code = "panic", "internal error");
    }));
    Ok(())
}

/// The current core limit, for `doctor` and tests: `Some(0)` once [`apply`] ran.
#[must_use]
pub fn core_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        rustix::process::getrlimit(rustix::process::Resource::Core).current
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Whether `options` ask to stay dumpable: only a debug build's tests can; a release build never.
#[must_use]
pub fn keeps_dumpable(options: &crate::Options) -> bool {
    #[cfg(debug_assertions)]
    {
        options.keep_dumpable
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = options;
        false
    }
}
