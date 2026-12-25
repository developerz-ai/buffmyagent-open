//! [`Spawner::spawn`]: one run's process, from a [`CommandSpec`] the daemon built from this
//! machine only. The interface plan 107 builds runs on.
//!
//! | Field | Where it comes from |
//! |---|---|
//! | `program` | a [`Program`]: a local probe, never a frame |
//! | `args` | the runtime adapter's code |
//! | `env` | a [`ChildEnv`]: the allow list, the person's local list, the run handle |
//! | `cwd` | a [`WorkDir`]: a local binding, or a directory the daemon made |
//! | `proxy` | the person's local proxy setting; one that needs a login is refused here |
//!
//! There is no `Deserialize` on any of them: no frame becomes a [`CommandSpec`].

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;

use bma_broker::Needles;
use bma_types::Code;

use crate::env::{ChildEnv, ProxySetting};
use crate::output::OutputLimits;
use crate::probe::Program;
use crate::records::{Records, valid_run};
use crate::stop::Ladder;
use crate::trampoline::Sandbox;
use crate::workspace::WorkDir;

pub use crate::child::{Child, Exit};

/// What the run reads on its standard input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stdin {
    /// Nothing: end of file at once.
    #[default]
    Null,
    /// A pipe the caller writes ([`Child::take_stdin`]).
    Piped,
}

/// One process to start. Not deserializable: a frame never becomes one.
///
/// ```compile_fail
/// let spec: bma_proc::CommandSpec = serde_json::from_str("{}").unwrap();
/// ```
pub struct CommandSpec {
    /// What to execute.
    pub program: Program,
    /// Its arguments, after the program name.
    pub args: Vec<OsString>,
    /// Its whole environment.
    pub env: ChildEnv,
    /// Its working directory.
    pub cwd: WorkDir,
    /// Its standard input.
    pub stdin: Stdin,
    /// What it may reach (`105/12`).
    pub sandbox: Sandbox,
    /// The person's proxy for runs, if any.
    pub proxy: Option<ProxySetting>,
    /// What to scrub from its output before any line leaves.
    pub redact: Needles,
}

/// Starts runs through the trampoline.
#[derive(Clone, Debug)]
pub struct Spawner {
    pub(crate) trampoline: PathBuf,
    pub(crate) ladder: Ladder,
    pub(crate) output: OutputLimits,
    pub(crate) records: Option<Records>,
}

impl Spawner {
    /// A spawner whose trampoline is `trampoline_exe` (the helper binary, which routes
    /// [`crate::trampoline::COMMAND`] to [`crate::trampoline::run`]).
    #[must_use]
    pub fn new(trampoline_exe: PathBuf) -> Self {
        Self {
            trampoline: trampoline_exe,
            ladder: Ladder::default(),
            output: OutputLimits::default(),
            records: None,
        }
    }

    /// Uses `ladder` for graceful stops.
    #[must_use]
    pub fn with_ladder(mut self, ladder: Ladder) -> Self {
        self.ladder = ladder;
        self
    }

    /// Uses `limits` for output.
    #[must_use]
    pub fn with_output(mut self, limits: OutputLimits) -> Self {
        self.output = limits;
        self
    }

    /// Keeps a crash-recovery record of each run in `records`.
    #[must_use]
    pub fn with_records(mut self, records: Records) -> Self {
        self.records = Some(records);
        self
    }

    /// Starts run `run` (a UUID or slug: it names the record file). Must be called inside a
    /// tokio runtime.
    ///
    /// # Errors
    ///
    /// - [`Code::HostProxyRefused`]: the proxy needs a login. Nothing is started.
    /// - [`Code::HelperPathRefused`]: the working directory changed since its lookup, or the run
    ///   id is not a file name.
    /// - [`Code::HelperSandboxUnavailable`]: its rules name a path that is no text.
    /// - [`Code::HelperUnsupported`]: the trampoline could not start, or this system has no
    ///   process groups yet (Windows).
    pub fn spawn(&self, run: &str, spec: CommandSpec) -> Result<Child, Code> {
        if !valid_run(run) {
            return Err(Code::HelperPathRefused);
        }
        let mut env = spec.env.clone();
        if let Some(proxy) = &spec.proxy {
            env.proxy(proxy)?;
        }
        spec.cwd.recheck()?;
        let args = crate::trampoline::args(
            spec.cwd.path(),
            &spec.sandbox,
            spec.program.path(),
            &spec.args,
        )
        .map_err(|why| why.code())?;
        let mut command = std::process::Command::new(&self.trampoline);
        command
            .env_clear()
            .envs(env.pairs())
            .args(args)
            .stdin(match spec.stdin {
                Stdin::Null => Stdio::null(),
                Stdin::Piped => Stdio::piped(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::child::start(self, run, command, &spec.redact)
    }
}
