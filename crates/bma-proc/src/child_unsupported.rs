//! [`Child`] where runs are not built yet (Windows: job objects are owner-blocked). Nothing
//! starts: [`start`] is `X_HELPER_UNSUPPORTED`, so no [`Child`] exists.

use std::time::Duration;

use bma_broker::Needles;
use bma_shim::run_gate::RunTree;
use bma_types::Code;

use crate::output::Lines;
use crate::spawn::Spawner;
use crate::stop::{StopMode, Stopped};

/// How a run's leader ended, with its meter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    /// Its exit status, when it exited.
    pub code: Option<i32>,
    /// The signal that ended it, when one did.
    pub signal: Option<i32>,
    /// From spawn to exit.
    pub wall: Duration,
    /// Its CPU time.
    pub cpu: Duration,
}

/// A run's process tree. Never built on this system.
pub struct Child {
    never: std::convert::Infallible,
}

pub(crate) fn start(
    _spawner: &Spawner,
    _run: &str,
    _command: std::process::Command,
    _redact: &Needles,
) -> Result<Child, Code> {
    Err(Code::HelperUnsupported)
}

impl Child {
    /// The leader's pid.
    #[must_use]
    pub fn pid(&self) -> i32 {
        match self.never {}
    }
    /// The run's session and group.
    #[must_use]
    pub fn tree(&self) -> RunTree {
        match self.never {}
    }
    /// The output.
    pub fn lines(&self) -> Option<Lines> {
        match self.never {}
    }
    /// The program's stdin.
    pub fn take_stdin(&self) -> Option<tokio::process::ChildStdin> {
        match self.never {}
    }
    /// Whether the program itself still runs.
    #[must_use]
    pub fn program_running(&self) -> bool {
        match self.never {}
    }
    /// How the run ended, once it did.
    #[must_use]
    pub fn exited(&self) -> Option<Exit> {
        match self.never {}
    }
    /// What of the run is alive now.
    #[must_use]
    pub fn alive(&self) -> Stopped {
        match self.never {}
    }
    /// Waits for the leader.
    pub async fn wait(&self) -> Exit {
        match self.never {}
    }
    /// Wall time.
    #[must_use]
    pub fn wall_time(&self) -> Duration {
        match self.never {}
    }
    /// CPU time.
    #[must_use]
    pub fn cpu_time(&self) -> Duration {
        match self.never {}
    }
    /// Stops the run.
    pub async fn stop(&self, _mode: StopMode) -> Stopped {
        match self.never {}
    }
    /// Kills the run now.
    pub(crate) fn kill_now(&self) {
        match self.never {}
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        match self.never {}
    }
}
