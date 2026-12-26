//! What the binary hands this crate at start: the trampoline, where runners live, the base
//! environment, the pool's numbers and a clock. A library reads no environment of its own, so the
//! helper binary builds a [`Config`] and calls [`crate::configure`] before the daemon builds the
//! capabilities. These are facts of the machine; what a person allowed for one enrolment (runners
//! on, `binary` directories, approved pins) is that enrolment's `stdio.json` ([`crate::local`]),
//! read on every message.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A monotonic clock, injected so the pool's idle stop and backoff are tested without waiting.
pub trait Clock: Send + Sync {
    /// Time since an origin fixed for this clock's life.
    fn now(&self) -> Duration;
}

/// The real clock: time since it was made.
#[derive(Debug)]
pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// The pool's numbers (contracts, "Pooling and polling").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    /// Servers alive at once per enrolment.
    pub max_servers: usize,
    /// A server unused this long is stopped.
    pub idle: Duration,
    /// `initialize` must answer within this.
    pub start_timeout: Duration,
    /// The first wait after a failed start; it doubles.
    pub backoff_first: Duration,
    /// The longest wait between two starts.
    pub backoff_max: Duration,
    /// Failed starts in a row that open the breaker.
    pub breaker_after: u32,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            max_servers: 16,
            idle: Duration::from_secs(600),
            start_timeout: Duration::from_secs(30),
            backoff_first: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            breaker_after: 5,
        }
    }
}

/// The person this helper runs for, as the binary read it: what no server may reach
/// ([`crate::reach`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Person {
    /// Their home.
    pub home: PathBuf,
    /// Their folder for sockets, `/run/user/<uid>`.
    pub runtime: Option<PathBuf>,
    /// The helper's own folders: its settings, its state and its socket's.
    pub helper: Vec<PathBuf>,
    /// Those of them that hold keys.
    pub keys: Vec<PathBuf>,
}

/// Everything this crate needs from the machine.
#[derive(Clone)]
pub struct Config {
    /// The helper binary, which routes `bma_proc::trampoline::COMMAND` to the trampoline.
    pub trampoline: PathBuf,
    /// Absolute directories searched for `node`, `npm`, `uv`, `docker`: the person's `PATH` and
    /// known install locations, as the binary read them.
    pub runner_dirs: Vec<PathBuf>,
    /// The `PATH` a server starts with.
    pub child_path: OsString,
    /// `LANG` for a server, when the daemon has one.
    pub lang: Option<OsString>,
    /// Whose machine this is. Without it no server starts that has to be kept from their keys.
    pub person: Option<Person>,
    /// The pool's numbers.
    pub limits: PoolLimits,
    /// The graceful stop's waits before the kill.
    pub stop_grace: Duration,
    /// The pool's clock.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("trampoline", &self.trampoline)
            .field("runner_dirs", &self.runner_dirs)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// A config with the default limits and the system clock.
    #[must_use]
    pub fn new(trampoline: PathBuf, runner_dirs: Vec<PathBuf>, child_path: OsString) -> Self {
        Self {
            trampoline,
            runner_dirs,
            child_path,
            lang: None,
            person: None,
            limits: PoolLimits::default(),
            stop_grace: Duration::from_secs(2),
            clock: Arc::new(SystemClock::default()),
        }
    }
}
