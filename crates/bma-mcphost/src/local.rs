//! `stdio.json` in the enrolment's directory: what a person allowed at this machine (overview
//! Risks: "the helper starts only locally enabled runtimes"). Written only by `buffmyagent stdio`
//! ([`crate::local_write`]); no message type writes it. Read on every `mcp.*` message, so a change
//! applies at once, without a restart.
//!
//! | Field | Default | Rule |
//! |---|---|---|
//! | `runners` | none | a runner not listed is `X_HELPER_UNSUPPORTED`, cause `runner_off`, `mcp.resolve` included |
//! | `binary_dirs` | none | where a `binary` pin may sit; none refuses that runner |
//! | `require_local_pins` | `true` | a server runs only at a pin approved here (an owner may relax it by hand) |
//! | `pins` | none | approved pins per connection: runner, package, version, integrity, args, install scripts, env names |
//!
//! A pin the cloud sends that differs from every approval of its connection in any of those
//! fields is `X_HELPER_MCP_UNPINNED`, cause `not_approved_here`. A file that is there but does
//! not read (a link, too large, not this shape) refuses every message: `X_HELPER_ENROLMENT_INVALID`,
//! cause `stdio_json`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_types::{Code, ConnectionId};
use serde::{Deserialize, Serialize};

use crate::message::ServerSpec;
use crate::pin::{Pin, Runner};

/// The file name inside the enrolment's directory.
pub const STDIO_FILE: &str = "stdio.json";

pub(crate) const MAX_BYTES: u64 = 256 * 1024;

/// One pin a person approved at this machine for one connection.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// The connection it runs for.
    pub connection: ConnectionId,
    /// The runner.
    pub runner: Runner,
    /// Package, image or absolute path.
    pub package: String,
    /// Exact version or label.
    #[serde(default)]
    pub version: String,
    /// The integrity `mcp.resolve` answered.
    #[serde(default)]
    pub integrity: String,
    /// The server's own arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Package install scripts may run.
    #[serde(default)]
    pub install_scripts: bool,
    /// The names of the variables it may be given.
    #[serde(default)]
    pub env: Vec<String>,
}

impl Approval {
    /// An approval with no arguments, no variables and no install scripts.
    #[must_use]
    pub fn new(
        connection: ConnectionId,
        runner: Runner,
        package: &str,
        version: &str,
        integrity: &str,
    ) -> Self {
        Self {
            connection,
            runner,
            package: package.to_owned(),
            version: version.to_owned(),
            integrity: integrity.to_owned(),
            args: Vec::new(),
            install_scripts: false,
            env: Vec::new(),
        }
    }

    /// The approval of exactly `spec` for `connection`.
    #[must_use]
    pub fn of(connection: ConnectionId, spec: &ServerSpec) -> Self {
        Self {
            connection,
            runner: spec.runner,
            package: spec.package.clone(),
            version: spec.version.clone(),
            integrity: spec.integrity.clone(),
            args: spec.args.clone(),
            install_scripts: spec.install_scripts,
            env: spec.env.iter().map(|entry| entry.name.clone()).collect(),
        }
    }

    /// The checked pin it approves.
    ///
    /// # Errors
    ///
    /// The pin's refusals.
    pub fn pin(&self) -> Result<Pin, Refusal> {
        Pin::parse(
            self.runner,
            &self.package,
            &self.version,
            &self.integrity,
            &self.args,
            self.install_scripts,
        )
    }

    pub(crate) fn names(&self) -> BTreeSet<&str> {
        self.env.iter().map(String::as_str).collect()
    }
}

fn yes() -> bool {
    true
}

/// The file's shape.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    #[serde(default)]
    pub(crate) runners: Vec<Runner>,
    #[serde(default)]
    pub(crate) binary_dirs: Vec<PathBuf>,
    #[serde(default = "yes")]
    pub(crate) require_local_pins: bool,
    #[serde(default)]
    pub(crate) pins: Vec<Approval>,
}

impl Default for File {
    fn default() -> Self {
        Self {
            runners: Vec::new(),
            binary_dirs: Vec::new(),
            require_local_pins: true,
            pins: Vec::new(),
        }
    }
}

/// Reads `dir/stdio.json`: `Ok(None)` when missing, `Err(())` for anything that is not a plain
/// file of this shape within [`MAX_BYTES`].
pub(crate) fn read(dir: &Path) -> Result<Option<File>, ()> {
    use std::io::Read;
    let path = dir.join(STDIO_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !meta.file_type().is_file() || meta.len() > MAX_BYTES {
        return Err(());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| ())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    serde_json::from_value(value).map(Some).map_err(|_| ())
}

/// What a person allowed at this machine, read once for one message.
#[derive(Clone, Debug, Default)]
pub struct Local {
    file: File,
}

impl Local {
    /// Reads `stdio.json` in `enrolment_dir`. Missing: everything off.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID`, cause `stdio_json`, for a file that does not read.
    pub fn load(enrolment_dir: &Path) -> Result<Self, Refusal> {
        match read(enrolment_dir) {
            Ok(file) => Ok(Self {
                file: file.unwrap_or_default(),
            }),
            Err(()) => {
                tracing::warn!("stdio.json could not be read: every stdio server is refused");
                Err(Refusal::from(Code::HelperEnrolmentInvalid).with_cause("stdio_json"))
            }
        }
    }

    /// The runner was turned on here.
    #[must_use]
    pub fn runner_on(&self, runner: Runner) -> bool {
        self.file.runners.contains(&runner)
    }

    /// The runners turned on.
    #[must_use]
    pub fn runners(&self) -> &[Runner] {
        &self.file.runners
    }

    /// Where a `binary` pin may sit.
    #[must_use]
    pub fn binary_dirs(&self) -> &[PathBuf] {
        &self.file.binary_dirs
    }

    /// A server runs only at a pin approved here.
    #[must_use]
    pub fn require_local_pins(&self) -> bool {
        self.file.require_local_pins
    }

    /// Every approved pin.
    #[must_use]
    pub fn pins(&self) -> &[Approval] {
        &self.file.pins
    }

    /// `runner` is on.
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED`, cause `runner_off`.
    pub fn runner(&self, runner: Runner) -> Result<(), Refusal> {
        if self.runner_on(runner) {
            Ok(())
        } else {
            Err(Refusal::from(Code::HelperUnsupported).with_cause("runner_off"))
        }
    }

    /// `spec` (checked as `pin`) may run for `connection`: its runner is on and a person approved
    /// exactly this pin, these arguments, install scripts and variable names here.
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED` cause `runner_off`; `X_HELPER_MCP_UNPINNED` cause
    /// `not_approved_here`.
    pub fn admit(
        &self,
        connection: ConnectionId,
        spec: &ServerSpec,
        pin: &Pin,
    ) -> Result<(), Refusal> {
        self.runner(pin.runner)?;
        if !self.file.require_local_pins {
            return Ok(());
        }
        let names: BTreeSet<&str> = spec.env.iter().map(|entry| entry.name.as_str()).collect();
        let approved = self.file.pins.iter().any(|approval| {
            approval.connection == connection
                && approval.names() == names
                && approval.pin().is_ok_and(|approved| approved == *pin)
        });
        if approved {
            Ok(())
        } else {
            Err(Refusal::from(Code::HelperMcpUnpinned).with_cause("not_approved_here"))
        }
    }
}

pub use crate::local_write::{
    WriteError, add_binary_dir, add_pin, remove_binary_dir, remove_pins, set_runner,
};
