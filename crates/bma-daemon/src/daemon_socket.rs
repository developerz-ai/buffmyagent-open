//! The daemon's local socket: bound, served, and the runs its peers are held against.

use std::sync::Arc;

use bma_types::Code;
use tokio::sync::watch;

use super::{Config, Core};
#[cfg(unix)]
use crate::ipc::ControlPlane;
use crate::runs::Runs;

#[cfg(unix)]
pub(super) fn new_runs() -> Runs {
    use bma_shim::run_mode::{OsProcesses, own_session, own_uid};
    Runs::new(bma_shim::RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ))
}

#[cfg(unix)]
pub(super) async fn serve_socket(
    config: &Config,
    core: &Arc<Core>,
    runs: Arc<Runs>,
    stopped: watch::Receiver<bool>,
) -> Result<(), Code> {
    let listener = crate::ipc::bind(&config.socket).await?;
    tracing::info!("local socket ready");
    let control: Arc<dyn ControlPlane> = Arc::clone(core) as Arc<dyn ControlPlane>;
    tokio::spawn(crate::ipc::serve(listener, control, runs, stopped));
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn new_runs() -> Runs {
    struct NoProcesses;
    impl bma_shim::Processes for NoProcesses {
        fn tree_of(&self, _pid: i32) -> Option<bma_shim::run_gate::RunTree> {
            None
        }
    }
    Runs::new(bma_shim::RunHandles::new(0, None, Arc::new(NoProcesses)))
}

#[cfg(not(unix))]
pub(super) async fn serve_socket(
    _config: &Config,
    _core: &Arc<Core>,
    _runs: Arc<Runs>,
    _stopped: watch::Receiver<bool>,
) -> Result<(), Code> {
    tracing::warn!("the local socket is not built on this system: status reads files only");
    Ok(())
}
