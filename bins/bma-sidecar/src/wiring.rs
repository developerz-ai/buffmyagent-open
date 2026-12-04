//! The parts a production replica runs on, built here so tests drive the same wiring `main.rs`
//! serves with.
//!
//! With a key service ([`vault`]) a replica opens managed secrets, enforces their signed gates
//! ([`crate::gate`]), spends approvals in the store every replica shares ([`crate::approvals`])
//! and keeps upstream OAuth token sets in the vault ([`crate::custody`]). Without one it serves
//! secretless calls only: a managed item is refused, an approval is `X_HELPER_UNSUPPORTED` and
//! the OAuth routes answer `X_HELPER_UNSUPPORTED`.
//!
//! Every replica reads the active pointer conditionally on every call (`pointer_reuse_secs: 0`,
//! the vault's default),
//! so a retired version stops opening on all replicas at once. The cost is one conditional read
//! of the key store per call with a managed secret.
//!
//! `op`: each call's `HOME` is made under the scratch directory (`BROKER_SCRATCH_DIR`). When
//! the image has `op`, the scratch directory must be writable and `op` must answer as 2.x, or
//! the process refuses to start: an `op` that silently vanished would answer every `op://`
//! reference as unavailable.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bma_broker::Broker;
use bma_exec::oauth::OAuthCustody;
use bma_exec::{ApprovalStore, Executor, MemoryHandles, Parts};
use bma_keysvc::KeyService;
use bma_managed::{EntryKeys, InvalidLimits, Limits, ManagedVault};
use bma_resolve::{Clock, OpRegion, OpSource, Source};
use bma_types::Code;
use bma_vault::OsRandom;

pub use crate::approvals::NoSharedApprovals;
use crate::approvals::SharedApprovals;
use crate::custody::ManagedTokens;
use crate::gate::SignedGate;
use crate::keys::{ManagedKeyring, NoKeyService, SystemClock};
use crate::lease::ManagedLease;

/// Where the image installs `op` 2.x (Dockerfile.sidecar).
pub const OP_PATH: &str = "/usr/local/bin/op";

/// The vault's numbers on a sidecar: the crate's default, which is the spec's with the pointer
/// read on every call.
#[must_use]
pub fn vault_limits() -> Limits {
    Limits::default()
}

/// The managed vault of one replica over `keys`, on the system clock and the OS random source.
///
/// # Errors
///
/// [`InvalidLimits`] when [`vault_limits`] breaks a relation the vault's fences rest on.
pub fn vault(
    keys: Arc<dyn KeyService>,
    entry: EntryKeys,
) -> Result<Arc<ManagedVault>, InvalidLimits> {
    ManagedVault::new(
        keys,
        bma_keysvc::system_clock(),
        Box::new(OsRandom),
        entry,
        vault_limits(),
    )
    .map(Arc::new)
}

/// One replica's parts: the cloud `broker`, `op` when the image has it, no `bws`, and with a
/// `vault` the managed keyring, the signed gate and the shared approval store.
#[must_use]
pub fn parts(
    broker: Broker,
    op: Option<Arc<dyn Source + Send + Sync>>,
    replica: String,
    vault: Option<Arc<ManagedVault>>,
) -> Parts {
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
    let (keyring, approvals): (ManagedKeyring, Arc<dyn ApprovalStore>) = match vault {
        Some(vault) => (
            ManagedKeyring::new(vault.clone()),
            Arc::new(SharedApprovals::new(vault)),
        ),
        None => (
            ManagedKeyring::new(Arc::new(NoKeyService)),
            Arc::new(NoSharedApprovals),
        ),
    };
    Parts {
        broker,
        keyring: Arc::new(keyring),
        op,
        // `bws` is not in the image: its license is the owner's decision (Dockerfile.sidecar).
        bw: None,
        // Without signed gates on the secret this gate allows: the app already decided.
        gate: Arc::new(SignedGate::new(clock.clone())),
        clock,
        handles: Arc::new(MemoryHandles::new()),
        approvals,
        replica,
    }
}

/// The executor over `parts`, with upstream OAuth custody in `vault` when there is one. Pass the
/// vault `parts` was built with.
#[must_use]
pub fn executor(parts: Parts, vault: Option<Arc<ManagedVault>>) -> Executor {
    let executor = Executor::new(parts);
    match vault {
        Some(vault) => executor.with_oauth(Arc::new(OAuthCustody {
            vault: Arc::new(ManagedTokens::new(vault.clone())),
            lease: Arc::new(ManagedLease::new(vault)),
        })),
        None => executor,
    }
}

/// Why the process refuses to start with `op` installed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    /// The scratch directory cannot hold a call's `HOME`.
    #[error(
        "BROKER_SCRATCH_DIR ({0}) is not a writable directory and op needs one: mount an emptyDir there"
    )]
    ScratchNotWritable(PathBuf),
    /// `op` is installed but does not answer as 2.x.
    #[error("op is installed but unusable ({})", .0.as_str())]
    Unusable(Code),
}

/// `op` from `path`, `None` when there is no file there.
///
/// # Errors
///
/// [`OpError`] when `op` is there but `scratch` is not writable or `op` does not answer as 2.x.
pub fn op_source(
    path: &Path,
    scratch: &Path,
) -> Result<Option<Arc<dyn Source + Send + Sync>>, OpError> {
    if !path.exists() {
        return Ok(None);
    }
    if !writable(scratch) {
        return Err(OpError::ScratchNotWritable(scratch.to_path_buf()));
    }
    // One region for every org until the reference carries it (follow-up of slice 08).
    let source = bma_resolve::locate(&[path.to_path_buf()], bma_resolve::op::MAJOR, scratch)
        .and_then(|cli| OpSource::new(cli, OpRegion::default()))
        .map_err(OpError::Unusable)?;
    Ok(Some(Arc::new(source)))
}

/// True when a directory can be made, and removed, inside `dir`.
fn writable(dir: &Path) -> bool {
    let check = dir.join(format!(".bma-sidecar-write-{}", std::process::id()));
    let _ = std::fs::remove_dir(&check);
    std::fs::create_dir(&check).is_ok() && std::fs::remove_dir(&check).is_ok()
}
