//! The fake Google and the transports that reach it: in process ([`Local`]), or over TLS through
//! `bma-broker` (`pki`).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod google;
pub mod kms;
pub mod pki;

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bma_keysvc::gcp::{GcpConfig, GcpKeyService, Http, HttpRequest, HttpResponse};
use bma_keysvc::{Clock, KeyError};

pub use google::{Google, KEY, SUBJECT, Seen};

/// Hands requests to a [`Google`] in this process. Scripted answers queued with
/// [`Local::script`] go first, each to the first request for its host.
pub struct Local {
    pub google: Arc<Google>,
    scripted: Mutex<VecDeque<(&'static str, u16, Vec<u8>)>>,
}

impl Local {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            google: Arc::new(Google::new()),
            scripted: Mutex::default(),
        })
    }

    /// The next request to `host` answers `status` and `body`, and the fake never sees it.
    pub fn script(&self, host: &'static str, status: u16, body: &str) {
        self.scripted
            .lock()
            .unwrap()
            .push_back((host, status, body.as_bytes().to_vec()));
    }
}

/// The parts of an absolute URL the fake routes on.
pub fn split(url: &str) -> (String, String) {
    let rest = url.strip_prefix("https://").unwrap();
    let at = rest.find('/').unwrap();
    (rest[..at].to_owned(), rest[at..].to_owned())
}

impl Http for Local {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError> {
        let (host, target) = split(&request.url);
        let bearer = request.bearer.as_ref().map(|token| {
            ["access-1", "access-2", "access-3", "impersonated-token"]
                .into_iter()
                .find(|known| token.is(known))
                .unwrap_or("unknown")
                .to_owned()
        });
        let seen = Seen {
            method: request.method.to_string(),
            host: host.clone(),
            target,
            bearer,
            content_type: request.content_type.map(str::to_owned),
            body: request.body.to_vec(),
        };
        let mut scripted = self.scripted.lock().unwrap();
        if let Some(at) = scripted.iter().position(|(h, _, _)| *h == host) {
            let (_, status, body) = scripted.remove(at).unwrap();
            self.google.0.lock().unwrap().seen.push(seen);
            return Ok(HttpResponse {
                status,
                body: body.into(),
            });
        }
        drop(scripted);
        let (status, body) = self.google.answer(seen);
        Ok(HttpResponse {
            status,
            body: body.into(),
        })
    }
}

/// A clock a test moves by hand.
pub fn manual(start: u64) -> (Clock, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(start));
    let read = now.clone();
    (Arc::new(move || read.load(Ordering::SeqCst)), now)
}

/// A config whose token file in `dir` holds [`SUBJECT`].
pub fn config(dir: &Path) -> GcpConfig {
    let token_file = dir.join("token");
    std::fs::write(&token_file, format!("{SUBJECT}\n")).unwrap();
    GcpConfig {
        project: "p".into(),
        location: "l".into(),
        key_ring: "r".into(),
        key: "k".into(),
        bucket: "bucket".into(),
        audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/k3s".into(),
        token_file,
        impersonate: None,
        object_prefix: "env/".into(),
    }
}

/// The adapter over `http`, with a clock at 1 000 000.
pub fn service(dir: &Path, http: Arc<dyn Http>) -> (GcpKeyService, Arc<AtomicU64>) {
    let (clock, now) = manual(1_000_000);
    (GcpKeyService::new(config(dir), http, clock).unwrap(), now)
}
