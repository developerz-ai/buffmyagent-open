//! A scripted capability, registered in every test binary of this crate, that holds what a kill
//! must stop: runs in a `bma_proc::RunTree` (by project), stdio servers (real children stopped
//! through `bma_proc`), a long query stand-in (a task), and a cache holding a secret. Its
//! `shutdown` stops what the reason covers and reports `/proc`'s counts through `bma_proc`. Two
//! request types stand for work in flight: `run.start` (answers when cancelled) and `run.log`
//! (never answers, so only a drop ends it).
//!
//! The registry builds a capability from a scope alone, so each enrolment's [`Fixture`] is found
//! by its state directory in a table, as `bma-handles` does.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bma_broker::SecretBytes;
use bma_capability::{BoxFuture, Capability, Ctx, Json, KillScope, Refusal, Shutdown, Stopped};
use bma_proc::{Child, RunTree, StopMode};
use bma_types::Code;

/// What one enrolment's fixture holds.
#[derive(Default)]
pub struct Fixture {
    pub tree: RunTree,
    /// `(run, project)` of each root run.
    pub roots: Mutex<Vec<(String, String)>>,
    pub servers: Mutex<Vec<Arc<Child>>>,
    pub query: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub cache: Mutex<Option<SecretBytes>>,
    /// Never finishes a shutdown (the bound's test).
    pub hang: AtomicBool,
    /// Every reason it was told.
    pub told: Mutex<Vec<Shutdown>>,
}

fn table() -> &'static Mutex<HashMap<PathBuf, Arc<Fixture>>> {
    static TABLE: OnceLock<Mutex<HashMap<PathBuf, Arc<Fixture>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The fixture of the enrolment whose state directory is `state`.
pub fn of(state: &Path) -> Arc<Fixture> {
    let mut table = table().lock().unwrap();
    Arc::clone(table.entry(state.to_path_buf()).or_default())
}

fn add(total: &mut Stopped, one: Stopped) {
    total.stopped += one.stopped;
    total.survivors += one.survivors;
}

impl Fixture {
    /// Starts a root run `run` of `project` (and registers it), returning its session.
    pub fn start_run(&self, run: &str, parent: Option<&str>, project: &str, child: Child) -> i32 {
        self.tree.register(run, parent).unwrap();
        let session = child.pid();
        self.tree.attach(run, Arc::new(child)).unwrap();
        if parent.is_none() {
            self.roots
                .lock()
                .unwrap()
                .push((run.into(), project.into()));
        }
        session
    }

    async fn stop_runs(&self, runs: Vec<String>) -> Stopped {
        let mut total = Stopped::default();
        for run in runs {
            // A run this enrolment does not hold stops nothing (and says nothing about it).
            if let Ok(stopped) = self.tree.stop_tree(&run, StopMode::Kill).await {
                add(&mut total, stopped);
            }
        }
        total
    }

    async fn stop(&self, reason: &Shutdown) -> Stopped {
        self.told.lock().unwrap().push(reason.clone());
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let roots = self.roots.lock().unwrap().clone();
        match reason {
            Shutdown::Exit | Shutdown::Kill(KillScope::All) => {
                let mut total = self
                    .stop_runs(roots.into_iter().map(|(run, _)| run).collect())
                    .await;
                let servers: Vec<_> = self.servers.lock().unwrap().drain(..).collect();
                for server in servers {
                    add(&mut total, server.stop(StopMode::Kill).await);
                }
                let query = self.query.lock().unwrap().take();
                if let Some(query) = query {
                    query.abort();
                    let _ = query.await;
                    add(
                        &mut total,
                        Stopped {
                            stopped: 1,
                            survivors: 0,
                        },
                    );
                }
                // Zeroized as it drops.
                drop(self.cache.lock().unwrap().take());
                total
            }
            Shutdown::Kill(KillScope::Project(project)) => {
                let runs = roots
                    .into_iter()
                    .filter(|(_, p)| p == project)
                    .map(|(r, _)| r);
                self.stop_runs(runs.collect()).await
            }
            Shutdown::Kill(KillScope::Runs(runs)) => self.stop_runs(runs.clone()).await,
            Shutdown::Evict(_) => Stopped::default(),
        }
    }
}

struct FixtureCapability(Arc<Fixture>);

impl Capability for FixtureCapability {
    /// `run.start` answers once its cancel fires; `run.log` never answers, cancel or not.
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        _body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        let mut cancel = ctx.cancel.clone();
        Box::pin(async move {
            match t {
                "run.start" => {
                    cancel.cancelled().await;
                    let mut out = Json::new();
                    out.insert("cancelled".into(), true.into());
                    Ok(out)
                }
                "run.log" => std::future::pending().await,
                _ => Err(Refusal::from(Code::HelperUnsupported)),
            }
        })
    }

    fn shutdown<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Stopped> {
        Box::pin(self.0.stop(reason))
    }
}

bma_capability::register!("test-fixture", ["run.start", "run.log"], |scope| Ok(
    Arc::new(FixtureCapability(of(&scope.dirs.state)))
));
