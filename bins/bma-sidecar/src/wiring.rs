//! The parts a production replica runs on, built here so tests drive the same wiring `main.rs`
//! serves with.
//!
//! Approvals: a spent nonce must be seen by every replica, and the store they would share is
//! slice 25's create-only object in the key store bucket. Until it exists [`NoSharedApprovals`]
//! refuses every request that carries an `approval` with `X_HELPER_UNSUPPORTED`. The executor
//! consumes the nonce after the gate and before the send, so a refused call dials nothing. A
//! per-replica store would accept on replica B a proof already spent on replica A.
//!
//! `op`: each call's `HOME` is made under the scratch directory (`BROKER_SCRATCH_DIR`). When
//! the image has `op`, the scratch directory must be writable and `op` must answer as 2.x, or
//! the process refuses to start: an `op` that silently vanished would answer every `op://`
//! reference as unavailable.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bma_broker::Broker;
use bma_exec::{AllowAll, ApprovalStore, MemoryHandles, Parts};
use bma_resolve::{OpRegion, OpSource, Source};
use bma_types::{Code, OrgId};

use crate::keys::{ManagedKeyring, NoKeyService, SystemClock};

/// Where the image installs `op` 2.x (Dockerfile.sidecar).
pub const OP_PATH: &str = "/usr/local/bin/op";

/// No approval store is shared between replicas yet: every approval is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSharedApprovals;

impl ApprovalStore for NoSharedApprovals {
    fn consume(&self, _org: OrgId, _nonce: &str, _exp: u64) -> Result<(), Code> {
        Err(Code::HelperUnsupported)
    }
}

/// One replica's parts: the cloud `broker`, no key service (slice 25), `op` when the image has
/// it, no `bws`, the gate that allows (the app already decided), and no approvals.
#[must_use]
pub fn parts(broker: Broker, op: Option<Arc<dyn Source + Send + Sync>>, replica: String) -> Parts {
    Parts {
        broker,
        // Slice 25 replaces NoKeyService with the key service client.
        keyring: Arc::new(ManagedKeyring::new(Arc::new(NoKeyService))),
        op,
        // `bws` is not in the image: its license is the owner's decision (Dockerfile.sidecar).
        bw: None,
        clock: Arc::new(SystemClock),
        handles: Arc::new(MemoryHandles::new()),
        gate: Arc::new(AllowAll),
        // Slice 25 replaces this with the bucket every replica shares.
        approvals: Arc::new(NoSharedApprovals),
        replica,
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
