//! Process hardening of the daemon, before any key is read.
//!
//! | Step | Where | On failure |
//! |---|---|---|
//! | `RLIMIT_CORE` 0: no core file holds a key, a token or a value | unix | refuse to start |
//! | A panic writes its location only: never its message, which could quote payload memory | everywhere | - |
//! | Memory locking | everywhere | each secret's own pages, through `bma_broker::SecretBytes` only; nothing process-wide |
//!
//! No `unsafe`: the limit goes through `rustix`.

/// Why the daemon refuses to start.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HardenError {
    /// The core limit could not be set.
    #[error("refusing to start: could not set RLIMIT_CORE to 0")]
    CoreLimit,
}

/// Turns core dumps off and installs the panic hook.
///
/// # Errors
///
/// [`HardenError::CoreLimit`].
pub fn apply() -> Result<(), HardenError> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, zero).map_err(|_| HardenError::CoreLimit)?;
    }
    std::panic::set_hook(Box::new(|info| {
        let place = info
            .location()
            .map(|at| format!("{}:{}", at.file(), at.line()))
            .unwrap_or_else(|| "an unknown place".to_owned());
        eprintln!("buffmyagent: internal error at {place}");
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
