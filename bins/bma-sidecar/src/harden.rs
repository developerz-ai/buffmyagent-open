//! Process hardening, before anything is read or served.
//!
//! | Step | Where | On failure |
//! |---|---|---|
//! | No `DATABASE_URL`, no `PG*` variable: the sidecar has no database access, so one present is a manifest mistake | every system | refuse to start |
//! | Not root (uid or euid 0) | unix | refuse to start |
//! | `RLIMIT_CORE` 0: no core file holds a secret | unix | refuse to start |
//! | `PR_SET_DUMPABLE` 0: no ptrace by the same uid, no `/proc/<pid>/mem` | Linux | refuse to start |
//! | `mlockall(CURRENT \| FUTURE)`: no page is swapped out | Linux | best effort, logged |
//!
//! No `unsafe`: the calls go through `rustix`. On Windows only the variable check applies.

/// Why the process refuses to start. Names a variable, never its value.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HardenError {
    /// A database variable is set.
    #[error(
        "refusing to start: {0} is set. The sidecar has no database access; remove every \
         DATABASE_URL and PG* variable from its environment"
    )]
    DatabaseVariable(String),
    /// Running as root.
    #[error("refusing to start as root: run as a non-root user (the image's is 65532)")]
    Root,
    /// A limit could not be set.
    #[error("refusing to start: could not {0}")]
    Limit(&'static str),
}

/// What [`apply`] could not do without refusing.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Memory is locked.
    pub memory_locked: bool,
}

/// Refuses a `DATABASE_URL` or any variable whose name starts with `PG`.
///
/// # Errors
///
/// [`HardenError::DatabaseVariable`] with the first such name, in the order given.
pub fn refuse_database_env<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), HardenError> {
    match names
        .into_iter()
        .find(|name| *name == "DATABASE_URL" || name.starts_with("PG"))
    {
        Some(name) => Err(HardenError::DatabaseVariable(name.to_owned())),
        None => Ok(()),
    }
}

/// Refuses to run as root.
///
/// # Errors
///
/// [`HardenError::Root`] when the real or effective uid is 0.
pub fn refuse_root() -> Result<(), HardenError> {
    #[cfg(unix)]
    {
        use rustix::process::{geteuid, getuid};
        if getuid().is_root() || geteuid().is_root() {
            return Err(HardenError::Root);
        }
    }
    Ok(())
}

/// Turns core dumps off, makes the process not dumpable, and locks memory when it can.
///
/// # Errors
///
/// [`HardenError::Limit`] when the core limit or the dumpable flag cannot be set.
pub fn apply() -> Result<Applied, HardenError> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, zero).map_err(|_| HardenError::Limit("set RLIMIT_CORE to 0"))?;
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::mm::{MlockAllFlags, mlockall};
        use rustix::process::{DumpableBehavior, Resource, getrlimit, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .map_err(|_| HardenError::Limit("set PR_SET_DUMPABLE to 0"))?;
        // With MCL_FUTURE every later mapping counts against RLIMIT_MEMLOCK, and one past it
        // fails: an allocation failure aborts the process. So lock only under no limit; the
        // broker still locks each secret's own pages (`SecretBytes`).
        let unlimited = getrlimit(Resource::Memlock).current.is_none();
        let locked = unlimited && mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE).is_ok();
        return Ok(Applied {
            memory_locked: locked,
        });
    }
    #[allow(unreachable_code)]
    Ok(Applied::default())
}
