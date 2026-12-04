//! What every handler shares: the executor, the tokens, the counters, the limits' permits and,
//! when a key service is configured, the managed vault with its readiness, read at most once
//! every few seconds so the probe stays cheap.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bma_exec::Executor;
use bma_managed::ManagedVault;
use bma_types::Code;

use crate::limits::{Admission, Limits};
use crate::metrics::Metrics;
use crate::tokens::AppTokens;

/// How long one answer of the key service's readiness check is reused.
pub const READY_REUSE: Duration = Duration::from_secs(5);
/// How long `/readyz` waits for the key service before it answers not ready.
pub const READY_WAIT: Duration = Duration::from_secs(3);

/// What every handler shares.
pub struct AppState {
    /// The executor.
    pub exec: Executor,
    /// The app's tokens.
    pub tokens: AppTokens,
    /// Set on SIGTERM: `/readyz` and every `/v1` route answer 503.
    pub draining: AtomicBool,
    /// Counters.
    pub metrics: Metrics,
    /// Permits for `/v1` calls in flight and their body bytes.
    pub(crate) admission: Admission,
    /// How long a request body may take to arrive.
    pub body_timeout: Duration,
    /// The managed vault; `None` when no key service is configured.
    pub vault: Option<Arc<ManagedVault>>,
    ready: Mutex<Option<(Instant, Result<(), Code>)>>,
    /// Held by the one probe that is asking the key service: the others wait for its answer.
    asking: tokio::sync::Mutex<()>,
}

impl AppState {
    /// The state over `exec`, accepting `tokens`, with the default [`Limits`] and no vault.
    #[must_use]
    pub fn new(exec: Executor, tokens: AppTokens) -> Arc<Self> {
        Self::with_limits(exec, tokens, Limits::default())
    }

    /// The state over `exec`, accepting `tokens`, within `limits`, with no vault.
    #[must_use]
    pub fn with_limits(exec: Executor, tokens: AppTokens, limits: Limits) -> Arc<Self> {
        Self::with_vault(exec, tokens, limits, None)
    }

    /// The state of a replica whose executor was wired with `vault`
    /// ([`crate::wiring::executor`]): the vault routes and `/readyz` use the same one.
    #[must_use]
    pub fn with_vault(
        exec: Executor,
        tokens: AppTokens,
        limits: Limits,
        vault: Option<Arc<ManagedVault>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            exec,
            tokens,
            draining: AtomicBool::new(false),
            metrics: Metrics::default(),
            admission: Admission::new(&limits),
            body_timeout: limits.body_timeout,
            vault,
            ready: Mutex::new(None),
            asking: tokio::sync::Mutex::new(()),
        })
    }

    /// True once draining started.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Starts draining.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    /// The permits behind the limits, for a reader of what is held now.
    #[must_use]
    pub fn admission(&self) -> &Admission {
        &self.admission
    }

    /// Whether the key service answers, for `/readyz`. `Ok` without a vault: a secretless
    /// replica needs none. An answer is reused for [`READY_REUSE`]; a key service that does not
    /// answer within [`READY_WAIT`] is not ready. One probe asks at a time: `/readyz` needs no
    /// bearer, and while the answer is old or the key service slow, every other probe waits for
    /// the one that is asking and takes its answer, instead of each starting a key service call
    /// (a root key operation) on its own blocking thread.
    ///
    /// # Errors
    ///
    /// `X_SECRET_SOURCE_UNAVAILABLE`, or the vault's own refusal.
    pub async fn key_service_ready(&self) -> Result<(), Code> {
        let Some(vault) = self.vault.clone() else {
            return Ok(());
        };
        let fresh = || {
            let cached = self.ready.lock().ok().and_then(|held| *held);
            cached
                .filter(|(at, _)| at.elapsed() < READY_REUSE)
                .map(|(_, answer)| answer)
        };
        if let Some(answer) = fresh() {
            return answer;
        }
        let _asking = self.asking.lock().await;
        // Answered while this probe waited for the one that asked.
        if let Some(answer) = fresh() {
            return answer;
        }
        let asked = tokio::task::spawn_blocking(move || vault.ready());
        let answer = match tokio::time::timeout(READY_WAIT, asked).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) | Err(_) => Err(Code::SecretSourceUnavailable),
        };
        if let Ok(mut held) = self.ready.lock() {
            *held = Some((Instant::now(), answer));
        }
        answer
    }
}
