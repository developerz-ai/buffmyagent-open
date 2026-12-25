//! `Tunnel::connect`: the long-lived dial loop, and the handle the rest of the helper holds.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bma_types::Code;
use futures_util::future::BoxFuture;
use rustls::ClientConfig;
use secrecy::SecretString;
use serde_json::Value;
use tokio::sync::{Notify, watch};

use crate::backoff::{Ended, Schedule};
use crate::dial::{LinkUrl, dial};
use crate::pace::Pacer;
use crate::session::Session;
use crate::wire::MAX_FRAME_BYTES;

/// Requests the helper works on at once. The node allows 256 outstanding per device.
pub const MAX_IN_FLIGHT: usize = 64;

/// Where the tunnel is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connecting,
    Online {
        since: SystemTime,
    },
    Backoff {
        until: SystemTime,
    },
    /// Two 401s in a row: the enrolment's credential is refused. Shown by `status` and `doctor`.
    AuthFailed {
        until: SystemTime,
    },
    Stopped,
}

/// Why the tunnel answered a request itself instead of the handler's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `MAX_IN_FLIGHT` requests are already running.
    Busy,
    /// The handler panicked, in a program that lets it: the helper installs
    /// `bma_types::contain`, whose hook ends the process first.
    Failed,
    /// The handler's answer is larger than a frame.
    TooLarge,
}

/// Fires when the socket a request came in on is gone: the node already answered its caller
/// offline. Work that has not started its side effect stops.
#[derive(Clone, Debug)]
pub struct Cancel(watch::Receiver<bool>);

impl Cancel {
    pub(crate) fn new(rx: watch::Receiver<bool>) -> Self {
        Self(rx)
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once cancelled.
    pub async fn cancelled(&mut self) {
        // A closed sender means the session is gone: that is a cancel too.
        let _ = self.0.wait_for(|cancelled| *cancelled).await;
    }
}

/// What the layer above does with frames. The tunnel knows nothing about helper messages.
pub trait Handlers: Send + Sync + 'static {
    /// The answer to one node `request`. Exactly one `response` goes back, whatever happens.
    fn on_request(&self, frame: Value, cancel: Cancel) -> BoxFuture<'static, Value>;
    /// A `frame` pushed by the node.
    fn on_frame(&self, frame: Value);
    /// The answer for a request the tunnel refused itself, for example `{ ok: false, code: "X_HELPER_BUSY" }`.
    fn refusal(&self, request: &Value, why: Refusal) -> Value;
}

/// The bearer token, asked on every dial. `fresh` after a 401: do not hand back a cached one.
pub trait Tokens: Send + Sync + 'static {
    fn token(&self, fresh: bool) -> BoxFuture<'static, Option<SecretString>>;
}

/// Dial settings. `tls` is the broker's rustls config, so the helper trusts one set of roots.
#[derive(Clone)]
pub struct Config {
    pub url: LinkUrl,
    pub tls: Arc<ClientConfig>,
    pub dial_timeout: Duration,
}

impl Config {
    #[must_use]
    pub fn new(url: LinkUrl, tls: Arc<ClientConfig>) -> Self {
        Self {
            url,
            tls,
            dial_timeout: Duration::from_secs(10),
        }
    }
}

/// Counters for `status` and `doctor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames from the node this side could not read, dropped.
    pub dropped_in: u64,
    /// Paced frames dropped: the queue was full, or the socket closed under them.
    pub dropped_out: u64,
    /// Sockets opened since start.
    pub connects: u64,
}

pub(crate) struct Shared {
    pub state: watch::Sender<State>,
    pub pacer: Mutex<Pacer>,
    pub wake: Notify,
    pub stop: watch::Sender<bool>,
    pub max_frame: AtomicUsize,
    pub dropped_in: AtomicU64,
    pub connects: AtomicU64,
    pub beats_muted: AtomicBool,
}

impl Shared {
    pub(crate) fn pacer(&self) -> std::sync::MutexGuard<'_, Pacer> {
        // A poisoned lock only means a panic elsewhere mid-push: the queue itself is still sound.
        self.pacer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The helper's hold on the tunnel. Cheap to clone.
#[derive(Clone)]
pub struct TunnelHandle {
    shared: Arc<Shared>,
}

impl TunnelHandle {
    /// Queues one frame for the node, paced. Refused when no socket is open or it is too large.
    pub fn send_frame(&self, frame: Value) -> Result<(), Code> {
        if !matches!(*self.shared.state.borrow(), State::Online { .. }) {
            return Err(Code::HelperOffline);
        }
        let text = crate::wire::DeviceFrame::Frame { frame }.encode();
        if text.len() > self.shared.max_frame.load(Ordering::Relaxed) {
            return Err(Code::HelperFrameTooLarge);
        }
        self.shared.pacer().push(text);
        self.shared.wake.notify_one();
        Ok(())
    }

    #[must_use]
    pub fn state(&self) -> State {
        *self.shared.state.borrow()
    }

    /// Every change of state, for a caller that waits on one.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<State> {
        self.shared.state.subscribe()
    }

    #[must_use]
    pub fn stats(&self) -> Stats {
        Stats {
            dropped_in: self.shared.dropped_in.load(Ordering::Relaxed),
            dropped_out: self.shared.pacer().dropped(),
            connects: self.shared.connects.load(Ordering::Relaxed),
        }
    }

    /// Closes the socket and stops dialling for good.
    pub fn stop(&self) {
        self.shared.stop.send_replace(true);
    }

    /// Test hook: stop or resume beats, to prove the node closes a silent socket.
    #[doc(hidden)]
    pub fn mute_beats(&self, muted: bool) {
        self.shared.beats_muted.store(muted, Ordering::Relaxed);
    }
}

pub struct Tunnel;

impl Tunnel {
    /// Starts the dial loop on the current tokio runtime and returns at once.
    pub fn connect(
        config: Config,
        tokens: Arc<dyn Tokens>,
        handlers: Arc<dyn Handlers>,
    ) -> TunnelHandle {
        let shared = Arc::new(Shared {
            state: watch::Sender::new(State::Connecting),
            pacer: Mutex::new(Pacer::new(Instant::now())),
            wake: Notify::new(),
            stop: watch::Sender::new(false),
            max_frame: AtomicUsize::new(MAX_FRAME_BYTES),
            dropped_in: AtomicU64::new(0),
            connects: AtomicU64::new(0),
            beats_muted: AtomicBool::new(false),
        });
        tokio::spawn(run(config, tokens, handlers, Arc::clone(&shared)));
        TunnelHandle { shared }
    }
}

async fn run(
    config: Config,
    tokens: Arc<dyn Tokens>,
    handlers: Arc<dyn Handlers>,
    shared: Arc<Shared>,
) {
    let mut schedule = Schedule::default();
    let mut stop = shared.stop.subscribe();
    let mut fresh = false;
    let mut replaced_logged = false;
    while !*stop.borrow() {
        shared.state.send_replace(State::Connecting);
        let ended = match tokens.token(fresh).await {
            None => Ended::Network,
            Some(token) => match dial(
                &config.url,
                Arc::clone(&config.tls),
                &token,
                config.dial_timeout,
            )
            .await
            {
                Err(ended) => ended,
                Ok(socket) => {
                    shared.connects.fetch_add(1, Ordering::Relaxed);
                    let opened = Instant::now();
                    let ended = Session::new(Arc::clone(&shared), Arc::clone(&handlers))
                        .run(socket)
                        .await;
                    schedule.connected_for(opened.elapsed());
                    ended
                }
            },
        };
        if *stop.borrow() {
            break;
        }
        let next = schedule.next(&ended);
        log(&ended, &mut replaced_logged);
        fresh = next.fresh_token;
        let until = SystemTime::now() + next.after;
        shared.state.send_replace(if next.auth_failed {
            State::AuthFailed { until }
        } else {
            State::Backoff { until }
        });
        tokio::select! {
            () = tokio::time::sleep(next.after) => {}
            _ = stop.wait_for(|stopped| *stopped) => break,
        }
    }
    shared.pacer().clear();
    shared.state.send_replace(State::Stopped);
}

/// One line per ending worth a person's attention. `replaced` is said once until it changes.
fn log(ended: &Ended, replaced_logged: &mut bool) {
    match ended {
        Ended::Closed { code: 1008, reason } if reason == "replaced" => {
            if !*replaced_logged {
                tracing::warn!("another process holds this helper's enrolment; waiting 5 minutes");
            }
            *replaced_logged = true;
            return;
        }
        Ended::Closed { code: 4001, .. } => tracing::warn!("closed as idle: beats were late"),
        Ended::WireVersion => tracing::warn!("the control plane speaks a newer device wire"),
        Ended::Refused { status, .. } => tracing::info!(status, "upgrade refused"),
        _ => {}
    }
    *replaced_logged = false;
}
