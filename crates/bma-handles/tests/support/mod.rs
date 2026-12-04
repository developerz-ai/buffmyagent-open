//! What every handle test shares: a store in a temporary directory, owners, a clock the test
//! moves, and a scope for the capability.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use bma_capability::{
    BoxFuture, Cancel, Capability, Ctx, Dirs, Host, Json, Refusal, Scope, Shutdown, Stopped,
};
use bma_exec::{Executor, HandleOwner};
use bma_handles::{Clock, Handles, Settings, Store};
use bma_types::{Code, ConnectionId, OrgId};
use serde_json::Value;

/// A clock the test sets.
#[derive(Default)]
pub struct FakeClock(AtomicU64);

impl FakeClock {
    pub fn at(now: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now)))
    }
    pub fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub const NOW: u64 = 1_800_000_000;

pub fn owner(org: u128, project: &str) -> HandleOwner {
    HandleOwner {
        org: OrgId::from_u128(org),
        project: project.into(),
        session: None,
    }
}

pub struct World {
    pub dir: tempfile::TempDir,
    pub clock: Arc<FakeClock>,
    pub store: Arc<Store>,
}

impl World {
    pub fn new() -> Self {
        Self::with(Settings::default())
    }

    pub fn with(settings: Settings) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::at(NOW);
        let store = Store::open(&dir.path().join("state"), settings, clock.clone()).unwrap();
        Self { dir, clock, store }
    }

    pub fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// The store of the same directory after a restart.
    pub fn restart(&mut self) {
        self.store = Store::open(&self.state(), self.store.settings(), self.clock.clone()).unwrap();
    }

    pub fn put(&self, owner: &HandleOwner, body: &[u8]) -> String {
        self.store
            .put_typed(owner, body, None, self.clock.now())
            .unwrap()
            .id
    }

    pub fn handles_dir(&self) -> PathBuf {
        self.store.dir().to_path_buf()
    }
}

/// Every regular file under `dir`, recursively.
pub fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(read) = std::fs::read_dir(dir) else {
        return out;
    };
    for item in read {
        let path = item.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

struct NoHost;

impl Host for NoHost {
    fn executor(&self, _connection: ConnectionId) -> Arc<Executor> {
        unreachable!("the handle capability never asks for an executor")
    }
    fn stop<'a>(&'a self, _reason: &'a Shutdown) -> BoxFuture<'a, Vec<(&'static str, Stopped)>> {
        Box::pin(async { Vec::new() })
    }
    fn paused(&self) -> Option<String> {
        None
    }
    fn set_paused(&self, _pause: Option<String>) -> Result<(), Code> {
        Ok(())
    }
}

pub fn scope(org: u128, state: &Path) -> Scope {
    let host: Weak<dyn Host> = Weak::<NoHost>::new();
    Scope {
        org: OrgId::from_u128(org),
        org_slug: format!("org-{org}"),
        helper_id: "helper".into(),
        dirs: Dirs {
            enrolment: state.join("enrolment"),
            state: state.to_path_buf(),
        },
        host,
    }
}

/// Sends one message to the capability as `scope`'s enrolment.
pub async fn call(cap: &Handles, scope: &Scope, t: &str, body: Value) -> Result<Json, Refusal> {
    let ctx = Ctx {
        scope,
        cancel: Cancel::never(),
    };
    let Value::Object(body) = body else {
        panic!("a body is an object")
    };
    cap.handle(&ctx, t, body).await
}

pub fn not_found() -> Refusal {
    Refusal::from(Code::BrokerHandleNotFound)
}
