//! [`Approval`]: one pin a person approved at this machine for one connection, as
//! `buffmyagent stdio pins add` writes it into `stdio.json`. It binds the runner, package,
//! version and integrity, the arguments, install scripts, every variable (a secret by name and,
//! when given, its sealed item; a literal by the hash of its value), and for `npx` and `uvx` the
//! digest of the full lock `mcp.resolve` answered ([`crate::lock`]), so a transitive dependency
//! is the one the person saw.

use std::collections::BTreeSet;

use bma_broker::Refusal;
use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::env::allowed_name;
use crate::message::ServerSpec;
use crate::pin::{Pin, Runner};
use crate::var::Var;

/// One approved pin.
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
    /// Every variable it may be given, exactly.
    #[serde(default)]
    pub env: Vec<Var>,
    /// The digest of the full lock (`npx`, `uvx`), as `mcp.resolve` answered it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<String>,
}

impl Approval {
    /// An approval with no arguments, no variables, no install scripts and no lock.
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
            lock: None,
        }
    }

    /// The approval of exactly `spec` for `connection`, with `lock`.
    #[must_use]
    pub fn of(connection: ConnectionId, spec: &ServerSpec, lock: Option<String>) -> Self {
        Self {
            connection,
            runner: spec.runner,
            package: spec.package.clone(),
            version: spec.version.clone(),
            integrity: spec.integrity.clone(),
            args: spec.args.clone(),
            install_scripts: spec.install_scripts,
            env: spec.env.iter().map(Var::of).collect(),
            lock,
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

    /// It may be written: an exact pin, each variable well formed under an allowed name, no
    /// name twice, and a lock digest for `npx` and `uvx` (64 lower-case hex digits).
    #[must_use]
    pub fn valid(&self) -> bool {
        let names: BTreeSet<&str> = self.env.iter().map(|var| var.name.as_str()).collect();
        let lock_ok = match (self.runner, &self.lock) {
            (Runner::Npx | Runner::Uvx, Some(lock)) => crate::lock::is_digest(lock),
            (Runner::Npx | Runner::Uvx, None) => false,
            (_, lock) => lock.is_none(),
        };
        self.pin().is_ok()
            && lock_ok
            && names.len() == self.env.len()
            && self
                .env
                .iter()
                .all(|var| var.well_formed() && allowed_name(&var.name))
    }

    /// It admits `spec`, checked as `pin`, for `connection`: the same pin and exactly its
    /// variables, each of the same kind and value (and item, when named).
    #[must_use]
    pub fn admits(&self, connection: ConnectionId, spec: &ServerSpec, pin: &Pin) -> bool {
        let sent: Vec<Var> = spec.env.iter().map(Var::of).collect();
        self.connection == connection
            && sent.len() == self.env.len()
            && sent
                .iter()
                .all(|var| self.env.iter().any(|approved| approved.admits(var)))
            && self.pin().is_ok_and(|approved| approved == *pin)
    }
}
