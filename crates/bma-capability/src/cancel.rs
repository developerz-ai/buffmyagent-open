//! [`Cancel`]: the signal that a request should stop.

use std::sync::OnceLock;

use tokio::sync::watch;

/// Fires a [`Cancel`]. Dropping it without firing leaves the request running.
#[derive(Debug)]
pub struct CancelSource(watch::Sender<bool>);

impl CancelSource {
    /// Tells every [`Cancel`] of this pair to stop.
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
}

/// Held by the work: cheap to clone, checked or awaited.
#[derive(Clone, Debug)]
pub struct Cancel(watch::Receiver<bool>);

impl Cancel {
    /// A source and the signal it fires.
    #[must_use]
    pub fn pair() -> (CancelSource, Self) {
        let (tx, rx) = watch::channel(false);
        (CancelSource(tx), Self(rx))
    }

    /// A signal that never fires: a local command, a test.
    #[must_use]
    pub fn never() -> Self {
        static NEVER: OnceLock<watch::Sender<bool>> = OnceLock::new();
        Self(NEVER.get_or_init(|| watch::channel(false).0).subscribe())
    }

    /// True once the request should stop.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the request should stop. Never resolves when the source was dropped
    /// unfired.
    pub async fn cancelled(&mut self) {
        if self.0.wait_for(|fired| *fired).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}
