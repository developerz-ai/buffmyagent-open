//! `buffmyagent run`: the daemon in the foreground.
//!
//! | Phase | Does |
//! |---|---|
//! | start | hardens, takes the state lock, opens the keystore and every enrolment (one that fails is reported, the others run), dials each tunnel, binds the socket |
//! | run | until SIGINT, SIGTERM or `stop` on the socket |
//! | stop | stops accepting, lets in-flight requests finish for up to 25 s, tells every capability `Exit`, stops the tunnels, forgets the tokens, removes the socket. Keys are zeroized as their owners drop |

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bma_capability::{Host, Shutdown};
use bma_types::Code;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::enrolment::{EnrolmentCtx, Options};
use crate::hello::HELPER_VERSION;
use crate::ipc::ControlPlane;
use crate::keystore::{self, StoreKind};
use crate::runs::Runs;
use crate::state::Layout;
use crate::tunnel;

/// How long in-flight requests may finish at shutdown.
pub const DRAIN: Duration = Duration::from_secs(25);

/// What `run` is started with.
#[derive(Clone, Debug)]
pub struct Config {
    /// The config and state directories.
    pub layout: Layout,
    /// The local socket.
    pub socket: PathBuf,
    /// Network and CLI settings for every enrolment.
    pub options: Options,
}

/// The running daemon, as the socket sees it.
pub struct Core {
    enrolments: Vec<Arc<EnrolmentCtx>>,
    failed: Vec<(String, Code)>,
    store: Option<StoreKind>,
    runs: Arc<Runs>,
    stop: watch::Sender<bool>,
}

impl Core {
    fn rows(&self) -> Vec<Value> {
        self.enrolments
            .iter()
            .map(|ctx| {
                json!({
                    "org": ctx.slug,
                    "tunnel": tunnel::state_word(ctx),
                    "paused": ctx.paused().is_some(),
                    "in_flight": ctx.in_flight(),
                })
            })
            .chain(self.failed.iter().map(
                |(slug, code)| json!({ "org": slug, "tunnel": "none", "error": code.as_str() }),
            ))
            .collect()
    }

    fn doctor(&self) -> Value {
        let rows: Vec<Value> = self
            .enrolments
            .iter()
            .map(|ctx| {
                let gate = ctx.trust().gate();
                let marks = bma_egress::LocalMarks::load(&ctx.dirs.enrolment);
                json!({
                    "org": ctx.slug,
                    "tunnel": tunnel::state_word(ctx),
                    "token_error": ctx.tokens().last_error().map(Code::as_str),
                    "skew_ms": ctx.link.skew_ms(),
                    "messages": ctx.link.messages(),
                    "pins": if gate.pins().is_some() { "ok" } else { "tampered" },
                    "gates": if gate.gates().is_some() { "ok" } else { "tampered" },
                    "local_marks": format!("{:?}", marks.loaded()).to_lowercase(),
                    "dropped_frames": ctx.drops.total(),
                    "capabilities": ctx.capabilities().iter().map(|b| b.registration.name).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({
            "ok": true,
            "version": HELPER_VERSION,
            "keystore": self.store.map(StoreKind::as_str),
            "core_limit": crate::harden::core_limit(),
            "runs": self.runs.count(),
            "enrolments": rows,
            "failed": self.failed.iter().map(|(slug, code)| json!({ "org": slug, "code": code.as_str() })).collect::<Vec<_>>(),
        })
    }
}

impl ControlPlane for Core {
    fn answer(&self, cmd: &str) -> Value {
        match cmd {
            "status" => json!({
                "ok": true,
                "pid": std::process::id(),
                "version": HELPER_VERSION,
                "keystore": self.store.map(StoreKind::as_str),
                "enrolments": self.rows(),
            }),
            "doctor" => self.doctor(),
            "stop" => json!({ "ok": true }),
            _ => json!({ "ok": false, "code": Code::HelperUnsupported }),
        }
    }

    fn after(&self, cmd: &str) {
        if cmd == "stop" {
            self.stop.send_replace(true);
        }
    }
}

async fn open_all(
    layout: &Layout,
    options: &Options,
) -> (
    Vec<Arc<EnrolmentCtx>>,
    Vec<(String, Code)>,
    Option<StoreKind>,
) {
    let slugs = match layout.enrolled() {
        Ok(slugs) => slugs,
        Err(error) => {
            tracing::warn!(%error, "enrolments not read");
            return (Vec::new(), Vec::new(), None);
        }
    };
    if slugs.is_empty() {
        return (Vec::new(), Vec::new(), None);
    }
    let dir = layout.config_dir.clone();
    let store = tokio::task::spawn_blocking(move || keystore::open(&dir))
        .await
        .unwrap_or(Err(Code::HelperKeystoreUnavailable));
    let store = match store {
        Ok(store) => store,
        Err(code) => {
            return (
                Vec::new(),
                slugs.into_iter().map(|s| (s, code)).collect(),
                None,
            );
        }
    };
    let kind = store.kind();
    let (mut open, mut failed) = (Vec::new(), Vec::new());
    for slug in slugs {
        let (layout, options, store, name) = (
            layout.clone(),
            options.clone(),
            Arc::clone(&store),
            slug.clone(),
        );
        let opened = tokio::task::spawn_blocking(move || {
            EnrolmentCtx::open(&layout, &name, store.as_ref(), &options)
        })
        .await
        .unwrap_or(Err(Code::HelperEnrolmentInvalid));
        match opened {
            Ok(ctx) => open.push(ctx),
            Err(code) => {
                tracing::warn!(org = %slug, %code, "enrolment not opened");
                failed.push((slug, code));
            }
        }
    }
    (open, failed, Some(kind))
}

/// Runs the daemon until it is told to stop.
///
/// # Errors
///
/// Hardening failed, another daemon holds the state directory or the socket, or the socket
/// cannot be bound.
pub async fn run(config: Config) -> Result<(), Code> {
    let keep_dumpable = crate::harden::keeps_dumpable(&config.options);
    crate::harden::apply(keep_dumpable).map_err(|_| Code::HelperUnsupported)?;
    let _lock = config.layout.lock()?;
    let (enrolments, failed, store) = open_all(&config.layout, &config.options).await;
    for ctx in &enrolments {
        tunnel::connect(ctx, &config.options.net)?;
    }
    let (stop, stopped) = watch::channel(false);
    let runs = Arc::new(new_runs());
    let core = Arc::new(Core {
        enrolments,
        failed,
        store,
        runs: Arc::clone(&runs),
        stop,
    });
    serve_socket(&config, &core, runs, stopped.clone()).await?;
    wait_for_stop(stopped).await;
    tracing::info!("stopping");
    shutdown(&core).await;
    let _ = std::fs::remove_file(&config.socket);
    Ok(())
}

#[cfg(unix)]
fn new_runs() -> Runs {
    use bma_shim::run_mode::{OsProcesses, own_session, own_uid};
    Runs::new(bma_shim::RunHandles::new(
        own_uid(),
        own_session(),
        Arc::new(OsProcesses),
    ))
}

#[cfg(unix)]
async fn serve_socket(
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
fn new_runs() -> Runs {
    struct NoProcesses;
    impl bma_shim::Processes for NoProcesses {
        fn tree_of(&self, _pid: i32) -> Option<bma_shim::run_gate::RunTree> {
            None
        }
    }
    Runs::new(bma_shim::RunHandles::new(0, None, Arc::new(NoProcesses)))
}

#[cfg(not(unix))]
async fn serve_socket(
    _config: &Config,
    _core: &Arc<Core>,
    _runs: Arc<Runs>,
    _stopped: watch::Receiver<bool>,
) -> Result<(), Code> {
    tracing::warn!("the local socket is not built on this system: status reads files only");
    Ok(())
}

async fn wait_for_stop(mut stopped: watch::Receiver<bool>) {
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let terminate = async move {
        match term.as_mut() {
            Some(term) => {
                term.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
        _ = stopped.wait_for(|stop| *stop) => {}
    }
}

/// Stops accepting, drains, tells every capability, stops every tunnel.
pub async fn shutdown(core: &Core) {
    core.stop.send_replace(true);
    for ctx in &core.enrolments {
        ctx.begin_stopping();
    }
    let drains = core.enrolments.iter().map(|ctx| ctx.flight.idle());
    if tokio::time::timeout(DRAIN, futures_util::future::join_all(drains))
        .await
        .is_err()
    {
        tracing::warn!("requests still running after 25 s: cancelling them");
    }
    for ctx in &core.enrolments {
        let _ = ctx.stop(&Shutdown::Exit).await;
        if let Some(tunnel) = ctx.tunnel() {
            tunnel.stop();
        }
        ctx.tokens().forget().await;
        core.runs.end_all(&ctx.slug);
    }
}
