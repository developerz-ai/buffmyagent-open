//! TLS of the contract's port. The sidecar ends it itself, so the bearer and what a call carries
//! pass no third program in clear, and lets in only a client with a certificate of one
//! authority, before it reads a byte of HTTP. The bearer stays beside that: two locks.
//!
//! | Variable | Holds, as PEM |
//! |---|---|
//! | `BROKER_TLS_CERT_FILE` | The sidecar's certificate and what leads to its authority |
//! | `BROKER_TLS_KEY_FILE` | Its private key |
//! | `BROKER_TLS_CLIENT_CA_FILE` | The authority whose client certificates are let in, and no other |
//! | `BROKER_LISTEN` | The address the contract's port listens on. With the three above every address, `0.0.0.0`; without them `127.0.0.1`, and any that is not loopback is refused |
//!
//! A renewed certificate needs no restart: [`Tls::watch`] reads the files again every
//! [`RENEW_EVERY`], and connections made after that get the new ones. Files that do not fit
//! together (a mounted secret read while it is swapped) leave the ones before in use.
//!
//! The port speaks TLS 1.3 only and resumes no session: each connection shows its certificate.
//! `/healthz`, `/readyz` and `/metrics` are on the metrics port too, for a prober that has none.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::config::ConfigError;

/// How often the files are read again.
pub const RENEW_EVERY: Duration = Duration::from_secs(60);

const CERT: &str = "BROKER_TLS_CERT_FILE";
const KEY: &str = "BROKER_TLS_KEY_FILE";
const CLIENT_CA: &str = "BROKER_TLS_CLIENT_CA_FILE";

/// Where the certificate, its key and the clients' authority are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    /// `BROKER_TLS_CERT_FILE`.
    pub cert: PathBuf,
    /// `BROKER_TLS_KEY_FILE`.
    pub key: PathBuf,
    /// `BROKER_TLS_CLIENT_CA_FILE`.
    pub client_ca: PathBuf,
}

/// Why the files make no TLS. Names the variable, never what a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// The file is not there, or not readable by this user.
    #[error("the file of {0} cannot be read")]
    Unreadable(&'static str),
    /// No PEM of the kind asked for, or one that does not parse.
    #[error("the file of {0} does not hold what it should, as PEM")]
    Malformed(&'static str),
    /// The key is not the certificate's.
    #[error("BROKER_TLS_KEY_FILE is not the key of BROKER_TLS_CERT_FILE")]
    Mismatch,
}

/// Where the contract's port listens, and with which files.
///
/// # Errors
///
/// One of the three files without the others, an address that is none, or one beyond this machine
/// without the files.
pub fn listen_from_vars(
    vars: &BTreeMap<String, String>,
) -> Result<(IpAddr, Option<TlsFiles>), ConfigError> {
    let set = |name: &str| {
        vars.get(name)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    };
    let file = |name: &'static str| {
        set(name)
            .map(PathBuf::from)
            .ok_or(ConfigError::MissingTlsFile(name))
    };
    let tls = if [CERT, KEY, CLIENT_CA]
        .iter()
        .all(|name| set(name).is_none())
    {
        None
    } else {
        Some(TlsFiles {
            cert: file(CERT)?,
            key: file(KEY)?,
            client_ca: file(CLIENT_CA)?,
        })
    };
    let default = match tls {
        Some(_) => Ipv4Addr::UNSPECIFIED,
        None => Ipv4Addr::LOCALHOST,
    };
    let listen = match set("BROKER_LISTEN") {
        None => IpAddr::V4(default),
        Some(text) => text.parse().map_err(|_| ConfigError::BadListen)?,
    };
    if tls.is_none() && !listen.is_loopback() {
        return Err(ConfigError::PlainBeyondLoopback);
    }
    Ok((listen, tls))
}

/// The three files as read together, once.
struct Read {
    cert: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
    client_ca: Vec<u8>,
}

impl TlsFiles {
    fn read(&self) -> Result<Read, TlsError> {
        let file =
            |name, path: &PathBuf| std::fs::read(path).map_err(|_| TlsError::Unreadable(name));
        Ok(Read {
            cert: file(CERT, &self.cert)?,
            key: Zeroizing::new(file(KEY, &self.key)?),
            client_ca: file(CLIENT_CA, &self.client_ca)?,
        })
    }
}

impl Read {
    /// Tells one reading from another. Each part by its own digest, so no byte moves between two.
    fn digest(&self) -> [u8; 32] {
        let mut all = Sha256::new();
        for part in [&self.cert, &*self.key, &self.client_ca] {
            all.update(Sha256::digest(part));
        }
        all.finalize().into()
    }

    fn config(&self) -> Result<ServerConfig, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        for authority in certificates(CLIENT_CA, &self.client_ca)? {
            roots
                .add(authority)
                .map_err(|_| TlsError::Malformed(CLIENT_CA))?;
        }
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| TlsError::Malformed(CLIENT_CA))?;
        let key = PrivateKeyDer::from_pem_slice(&self.key).map_err(|_| TlsError::Malformed(KEY))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TlsError::Malformed(CERT))?
            .with_client_cert_verifier(clients)
            .with_single_cert(certificates(CERT, &self.cert)?, key)
            .map_err(|error| match error {
                rustls::Error::InconsistentKeys(_) => TlsError::Mismatch,
                _ => TlsError::Malformed(CERT),
            })?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(config)
    }
}

/// Every certificate of `pem`, at least one.
fn certificates(name: &'static str, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let found = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::Malformed(name))?;
    if found.is_empty() {
        return Err(TlsError::Malformed(name));
    }
    Ok(found)
}

struct Held {
    config: Arc<ServerConfig>,
    digest: [u8; 32],
}

/// The TLS the contract's port speaks now.
pub struct Tls {
    files: TlsFiles,
    held: RwLock<Held>,
}

impl Tls {
    /// Reads `files`.
    ///
    /// # Errors
    ///
    /// A file that cannot be read, holds something else, or a key of another certificate.
    pub fn open(files: TlsFiles) -> Result<Self, TlsError> {
        let read = files.read()?;
        let held = Held {
            config: Arc::new(read.config()?),
            digest: read.digest(),
        };
        Ok(Self {
            files,
            held: RwLock::new(held),
        })
    }

    /// Accepts one connection, on the files as they were last taken.
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        TlsAcceptor::from(held.config.clone())
    }

    /// Reads the files again and takes them for the connections from now on: `true` when they
    /// were others.
    ///
    /// # Errors
    ///
    /// As [`Tls::open`]. What was in use stays in use.
    pub fn renew(&self) -> Result<bool, TlsError> {
        let read = self.files.read()?;
        let digest = read.digest();
        if self
            .held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .digest
            == digest
        {
            return Ok(false);
        }
        let config = Arc::new(read.config()?);
        *self.held.write().unwrap_or_else(PoisonError::into_inner) = Held { config, digest };
        Ok(true)
    }

    /// [`Tls::renew`] every `every`, for as long as it is polled.
    pub async fn watch(self: Arc<Self>, every: Duration) {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let tls = self.clone();
            match tokio::task::spawn_blocking(move || tls.renew()).await {
                Ok(Ok(false)) => {}
                Ok(Ok(true)) => tracing::info!("renewed certificate in use"),
                Ok(Err(error)) => {
                    tracing::warn!(%error, "certificate files not taken: the ones before stay in use");
                }
                Err(_) => tracing::warn!("certificate files not read"),
            }
        }
    }
}
