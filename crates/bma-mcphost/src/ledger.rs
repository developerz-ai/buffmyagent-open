//! What each `(runner, package, version)` hashed to the first time this enrolment saw it. A
//! version is immutable at a registry: the same version with another integrity is the registry
//! changing under us, and is refused and reported (`X_HELPER_MCP_UNPINNED`, cause
//! `integrity_changed`) instead of being run.
//!
//! Only registries with immutable versions are held to it (`npx`, `uvx`): a docker tag moves by
//! design and a `binary` pin is its own hash.
//!
//! `ledger.json` in the cache directory, written whole through a temporary file and a rename.
//! It holds digests and names, never a secret.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use bma_broker::Refusal;
use bma_types::Code;

use crate::pin::{Pin, Runner, unpinned};

/// The ledger of one enrolment.
#[derive(Debug)]
pub struct Ledger {
    path: PathBuf,
    lock: Mutex<()>,
}

fn key(runner: Runner, package: &str, version: &str) -> String {
    format!("{}\n{package}\n{version}", runner.name())
}

fn tracked(runner: Runner) -> bool {
    matches!(runner, Runner::Npx | Runner::Uvx)
}

fn changed() -> Refusal {
    tracing::warn!("a registry served another artifact for a pinned version: refused");
    unpinned("integrity_changed")
}

impl Ledger {
    /// The ledger at `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn read(&self) -> BTreeMap<String, Vec<String>> {
        std::fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn write(&self, all: &BTreeMap<String, Vec<String>>) -> Result<(), Refusal> {
        let fail = |_| Refusal::from(Code::HelperPathRefused).with_cause("ledger");
        if let Some(dir) = self.path.parent() {
            crate::command::private_dir(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec(all).map_err(|_| Refusal::from(Code::HelperPathRefused))?;
        std::fs::write(&tmp, bytes).map_err(fail)?;
        std::fs::rename(&tmp, &self.path).map_err(fail)
    }

    /// Records what `(runner, package, version)` hashes to now. The first sighting is kept; a
    /// later one with another set is refused.
    ///
    /// # Errors
    ///
    /// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed`, or the file's failure.
    pub fn observe(
        &self,
        runner: Runner,
        package: &str,
        version: &str,
        integrities: &[String],
    ) -> Result<(), Refusal> {
        if !tracked(runner) {
            return Ok(());
        }
        let _guard = self.lock.lock().map_err(|_| Code::HelperBusy)?;
        let mut sorted = integrities.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut all = self.read();
        let key = key(runner, package, version);
        match all.get(&key) {
            Some(seen) if *seen == sorted => Ok(()),
            Some(_) => Err(changed()),
            None => {
                all.insert(key, sorted);
                self.write(&all)
            }
        }
    }

    /// Refuses a pin whose version was seen with other integrities.
    ///
    /// # Errors
    ///
    /// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed`.
    pub fn admit(&self, pin: &Pin) -> Result<(), Refusal> {
        if !tracked(pin.runner) {
            return Ok(());
        }
        let _guard = self.lock.lock().map_err(|_| Code::HelperBusy)?;
        match self
            .read()
            .get(&key(pin.runner, &pin.package, &pin.version))
        {
            Some(seen) if !seen.contains(&pin.integrity.text()) => Err(changed()),
            _ => Ok(()),
        }
    }
}
