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
//! | `registries` | none | docker registries besides Docker Hub a pin may name; any other is `X_HOST_PRIVATE_ADDRESS` cause `registry` |
//! | `modes` | none | how close one connection's server is kept, whatever its definition asks for ([`Chosen`]) |
//! | `reach` | none | what the person opened for one connection's server, and where it led then ([`Allowed`]) |
//! | `agreed` | none | what this machine leaves open, and the person agreed to |
//! | `unprotected` | `false` | servers may run where nothing keeps them from the person's keys |
//! | `pins` | none | approved pins per connection ([`crate::approval`]): runner, package, version, integrity, args, install scripts, every variable, the lock digest |
//!
//! The file is sealed under the enrolment's MAC key (`bma_approval::sealed`): one any other process
//! wrote, or changed, reads as everything off ([`Local::tampered`]) and is never overwritten. The
//! key is the one installed in `bma_approval::file_keys` for the enrolment's directory.
//!
//! A pin the cloud sends that differs from every approval of its connection in any of those
//! fields is `X_HELPER_MCP_UNPINNED`, cause `not_approved_here`. A file that is there but does
//! not read (a link, too large, not this shape) refuses every message: `X_HELPER_ENROLMENT_INVALID`,
//! cause `stdio_json`.

use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_sandbox::Open;
use bma_types::{Code, ConnectionId};
use serde::{Deserialize, Serialize};

pub use crate::allowed::Allowed;
pub use crate::approval::Approval;
use crate::message::ServerSpec;
pub use crate::mode::{Chosen, set_mode};
use crate::names::{docker_registry, is_docker_hub};
use crate::pin::{Pin, Runner};

/// The file name inside the enrolment's directory.
pub const STDIO_FILE: &str = "stdio.json";

pub(crate) const MAX_BYTES: u64 = 256 * 1024;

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
    #[serde(default)]
    pub(crate) registries: Vec<String>,
    #[serde(default = "yes")]
    pub(crate) require_local_pins: bool,
    #[serde(default)]
    pub(crate) pins: Vec<Approval>,
    // Written only once the person said something: an older helper refuses a name it does not know.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) reach: Vec<Allowed>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) agreed: Vec<Open>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) unprotected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) modes: Vec<Chosen>,
}

impl Default for File {
    fn default() -> Self {
        Self {
            runners: Vec::new(),
            binary_dirs: Vec::new(),
            registries: Vec::new(),
            require_local_pins: true,
            pins: Vec::new(),
            reach: Vec::new(),
            agreed: Vec::new(),
            unprotected: false,
            modes: Vec::new(),
        }
    }
}

/// What reading `stdio.json` found.
pub(crate) enum Read {
    /// No file: everything off.
    Missing,
    /// A sealed file of this shape.
    Sealed(File),
    /// A file that is not sealed under the enrolment's key (or no key is installed): it may
    /// have been written by any process of this user. Everything off; never overwritten.
    Tampered,
}

/// Reads `dir/stdio.json`; `Err(())` for a link, anything that is not a plain file within
/// [`MAX_BYTES`], or a sealed body that is not of this shape.
pub(crate) fn read(dir: &Path) -> Result<Read, ()> {
    use std::io::Read as _;
    let path = dir.join(STDIO_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Read::Missing),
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
    let Some(key) = bma_approval::file_keys::for_dir(dir) else {
        return Ok(Read::Tampered);
    };
    let Some(body) = bma_approval::sealed::open(&key, &bytes) else {
        return Ok(Read::Tampered);
    };
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    serde_json::from_value(value)
        .map(Read::Sealed)
        .map_err(|_| ())
}

/// What a person allowed at this machine, read once for one message.
#[derive(Clone, Debug, Default)]
pub struct Local {
    pub(crate) file: File,
    tampered: bool,
}

impl Local {
    /// Reads `stdio.json` in `enrolment_dir`. Missing, not sealed under the enrolment's key, or
    /// changed since it was sealed: everything off.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID`, cause `stdio_json`, for a file that does not read.
    pub fn load(enrolment_dir: &Path) -> Result<Self, Refusal> {
        let Some(local) = Self::look(enrolment_dir) else {
            tracing::warn!("stdio.json could not be read: every stdio server is refused");
            return Err(Refusal::from(Code::HelperEnrolmentInvalid).with_cause("stdio_json"));
        };
        if local.tampered {
            tracing::warn!("stdio.json is not sealed by this helper: every runner is off");
        }
        Ok(local)
    }

    /// As [`Local::load`], and says nothing in the log: for who looks again and again. `None` for a
    /// file that does not read.
    pub(crate) fn look(enrolment_dir: &Path) -> Option<Self> {
        let (file, tampered) = match read(enrolment_dir).ok()? {
            Read::Missing => (File::default(), false),
            Read::Sealed(file) => (file, false),
            Read::Tampered => (File::default(), true),
        };
        Some(Self { file, tampered })
    }

    /// The file is there but not sealed by this helper (or no key is installed): it reads as
    /// everything off until a person writes it again with `buffmyagent stdio` after removing it.
    #[must_use]
    pub fn tampered(&self) -> bool {
        self.tampered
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

    /// The docker registries on the person's own network listed here.
    #[must_use]
    pub fn registries(&self) -> &[String] {
        &self.file.registries
    }

    /// `runner` is on, and for `docker` the image's registry is Docker Hub or one the person
    /// listed here: nothing else (a name is no proof of where it resolves).
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED` cause `runner_off`; `X_HOST_PRIVATE_ADDRESS` cause `registry`.
    pub fn resolvable(&self, runner: Runner, package: &str) -> Result<(), Refusal> {
        self.runner(runner)?;
        if runner == Runner::Docker
            && let Some(registry) = docker_registry(package)
            && !is_docker_hub(registry)
            && !self.file.registries.iter().any(|listed| listed == registry)
        {
            return Err(Refusal::from(Code::HostPrivateAddress).with_cause("registry"));
        }
        Ok(())
    }

    /// `spec` (checked as `pin`) may run for `connection`: its runner is on, its registry is not
    /// a private one nobody listed, and a person approved exactly this pin, these arguments,
    /// install scripts and variables here. Answers the approved lock digest, if any.
    ///
    /// # Errors
    ///
    /// As [`Local::resolvable`]; `X_HELPER_MCP_UNPINNED` cause `not_approved_here`.
    pub fn admit(
        &self,
        connection: ConnectionId,
        spec: &ServerSpec,
        pin: &Pin,
    ) -> Result<LockRule, Refusal> {
        self.resolvable(pin.runner, &pin.package)?;
        if !self.file.require_local_pins {
            return Ok(LockRule::Any);
        }
        let approved = self
            .file
            .pins
            .iter()
            .find(|approval| approval.admits(connection, spec, pin))
            .ok_or_else(|| {
                Refusal::from(Code::HelperMcpUnpinned).with_cause("not_approved_here")
            })?;
        Ok(match &approved.lock {
            Some(lock) => LockRule::Must(lock.clone()),
            None => LockRule::Any,
        })
    }
}

/// What an install's full lock must hash to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockRule {
    /// Pins need no approval here (`require_local_pins` off), or the runner has no lock.
    Any,
    /// The digest approved at the machine.
    Must(String),
}

pub use crate::local_write::{
    WriteError, add_binary_dir, add_pin, add_registry, agree, allow, disallow, remove_binary_dir,
    remove_pins, remove_registry, set_runner,
};
