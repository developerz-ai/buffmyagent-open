//! A release channel on this machine: a server that answers with the files of [`signed`], and an
//! installed helper that looks at it.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../../bins/helper/tests/support/pki.rs"]
pub mod pki;
pub mod signed;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_broker::Trust;
use bma_update::{Config, Net, Release, Times, Updater};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

pub use signed::*;

/// The server, and the installed helper that looks at it.
pub struct World {
    pub dir: tempfile::TempDir,
    pub spec: Spec,
    addr: SocketAddr,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// The paths that were asked for, in order.
    pub asked: Arc<Mutex<Vec<String>>>,
    trust: Trust,
}

impl World {
    pub async fn new() -> Self {
        let pki = pki::Pki::new();
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let (served, log) = (Arc::clone(&files), Arc::clone(&asked));
        let handler: pki::Handler = Arc::new(move |request| {
            log.lock().unwrap().push(request.target.clone());
            match served.lock().unwrap().get(&request.target) {
                Some(body) => (200, Vec::new(), body.clone()),
                None => (404, Vec::new(), Vec::new()),
            }
        });
        let addr = pki::serve(pki.server("127.0.0.1"), handler).await;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pki.pem().as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        std::fs::create_dir(dir.path().join("bin")).unwrap();
        let mut spec = Spec::new();
        spec.url = format!("https://{addr}/program.gz");
        let world = Self {
            dir,
            spec,
            addr,
            files,
            asked,
            trust: Trust::with_roots(roots).unwrap(),
        };
        std::fs::write(world.exe(), b"the installed one").unwrap();
        world.publish();
        world
    }

    /// Signs the spec again and puts it on the server.
    pub fn publish(&self) {
        let made = self.spec.files();
        let mut files = self.files.lock().unwrap();
        for (name, body) in [
            ("keys.json", made.keys),
            ("keys.json.sig", made.keys_sig),
            ("manifest.json", made.manifest),
            ("manifest.json.sig", made.manifest_sig),
        ] {
            files.insert(format!("/stable/{name}"), body.to_vec());
        }
        files.insert("/program.gz".to_owned(), self.spec.packed.clone());
    }

    pub fn put(&self, path: &str, body: Vec<u8>) {
        self.files.lock().unwrap().insert(path.to_owned(), body);
    }

    pub fn exe(&self) -> PathBuf {
        self.dir.path().join("bin/buffmyagent")
    }

    pub fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    pub fn config(&self) -> Config {
        Config {
            release: Release {
                root: Some(self.spec.root.verifying_key()),
                product: "helper".to_owned(),
                channel: "stable".to_owned(),
                base: format!("https://{}/stable", self.addr),
                hosts: vec!["127.0.0.1".to_owned()],
            },
            exe: self.exe(),
            state_dir: self.state(),
            current: "1.0.0".parse().unwrap(),
            net: Net {
                trust: self.trust.clone(),
                loopback: true,
            },
            times: Times {
                first: Duration::ZERO,
                every: Duration::from_millis(50),
                idle: Duration::from_millis(10),
                connect: Duration::from_secs(3),
                again: Duration::from_secs(1000),
            },
        }
    }

    pub fn updater(&self) -> Updater {
        Updater::new(self.config())
    }
}
