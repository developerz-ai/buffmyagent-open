//! The configuration, from the environment only, read once by `main.rs` and handed here as a
//! map. An error names the variable, never its value.
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `ROLE` | `broker`. `relay` is slice 24 and refused by this build | `broker` |
//! | `PORT` | The contract's port | `8443` |
//! | `METRICS_PORT` | `/metrics` | `9090` |
//! | `BROKER_APP_TOKEN` | The app's bearer token, at least 32 bytes. Required | |
//! | `BROKER_APP_TOKEN_NEXT` | The next token, during a rotation | |
//! | `BROKER_DENY_CIDRS` | Comma-separated ranges the broker never dials (pods, services) | none |
//! | `BROKER_PROBE_TARGETS` | `probe-egress`: comma-separated `host:port` that must not connect | |
//! | `BROKER_PROBE_RELAY` | `probe-egress`: the relay's `host:port`, which must connect (slice 24) | none |
//! | `POD_NAME`, `HOSTNAME` | The replica name handles carry | random |
//! | `BROKER_MAX_IN_FLIGHT` | `/v1` calls one replica runs at once, 1 to 65536; past it 503 `X_HELPER_BUSY` | `256` |
//! | `BROKER_MAX_BODY_BYTES_IN_FLIGHT` | Bytes the bodies in flight may reserve together, 40 MiB to 64 GiB; past it 503 `X_HELPER_BUSY` | `536870912` (512 MiB) |
//! | `BROKER_SCRATCH_DIR` | An absolute, writable directory for each `op` call's `HOME`. With a read-only root the pod mounts an `emptyDir` here (plan 112) | `/tmp` |
//!
//! Where the contract's port listens (`BROKER_LISTEN`) and its certificate (`BROKER_TLS_*_FILE`)
//! are [`crate::tls`]'s, the managed vault's settings (`KEY_SERVICE` and what it needs)
//! [`crate::key_config`]'s.
//! `BROKER_EGRESS_ADDRS` (slice 22) is read by that slice; this build ignores it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use bma_broker::Cidr;
use zeroize::Zeroizing;

use crate::http::BODY_MAX;
use crate::key_config::VaultConfig;
use crate::limits::{Limits, MAX_BODY_BUDGET, MAX_IN_FLIGHT};
use crate::tls::{TlsFiles, listen_from_vars};
use crate::tokens::{AppTokens, MIN_TOKEN_BYTES};

/// `BROKER_SCRATCH_DIR` when unset.
pub const DEFAULT_SCRATCH: &str = "/tmp";

/// What the server needs.
#[derive(Debug)]
pub struct Config {
    /// The address the contract's port listens on: loopback without `tls`.
    pub listen: IpAddr,
    /// The contract's certificate and its clients' authority; `None`: plain HTTP, on loopback.
    pub tls: Option<TlsFiles>,
    /// The contract's port.
    pub port: u16,
    /// The metrics port.
    pub metrics_port: u16,
    /// The app's tokens.
    pub tokens: AppTokens,
    /// Ranges refused on top of the cloud profile's address classes.
    pub deny: Vec<Cidr>,
    /// The replica's name, when the environment gives one.
    pub replica: Option<String>,
    /// The in-flight limit and the body-read timeout (30 s, fixed).
    pub limits: Limits,
    /// Where each `op` call's `HOME` is made. Checked writable at start when `op` is installed.
    pub scratch: PathBuf,
    /// The managed vault's key service and entry keys; `None`: no managed vault.
    pub vault: Option<VaultConfig>,
}

/// What `probe-egress` needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Addresses that must refuse or time out.
    pub targets: Vec<String>,
    /// The relay, which must accept. None until slice 24 deploys one.
    pub relay: Option<String>,
}

/// Why the process refuses to start.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// `ROLE=relay`.
    #[error(
        "ROLE=relay is not served by this build: the relay role arrives with plan 104 slice 24"
    )]
    RelayRole,
    /// Any other role.
    #[error("ROLE must be `broker`")]
    UnknownRole,
    /// No token.
    #[error("BROKER_APP_TOKEN is required")]
    MissingToken,
    /// A token under 32 bytes.
    #[error("{0} must be at least 32 bytes")]
    ShortToken(&'static str),
    /// A port that is not a number from 1 to 65535.
    #[error("{0} must be a port number")]
    BadPort(&'static str),
    /// A range that does not parse.
    #[error("BROKER_DENY_CIDRS must be comma-separated address/length ranges")]
    BadCidr,
    /// An in-flight limit that is not a whole number from 1 to 65536.
    #[error("BROKER_MAX_IN_FLIGHT must be a whole number from 1 to 65536")]
    BadInFlight,
    /// A body budget under one 40 MiB body or over 64 GiB.
    #[error(
        "BROKER_MAX_BODY_BYTES_IN_FLIGHT must be a byte count from 41943040 (40 MiB) to 68719476736 (64 GiB)"
    )]
    BadBodyBudget,
    /// A scratch directory that is not an absolute path.
    #[error("BROKER_SCRATCH_DIR must be an absolute path")]
    BadScratch,
    /// An address to listen on that is none.
    #[error("BROKER_LISTEN must be an IP address, like 0.0.0.0")]
    BadListen,
    /// Plain HTTP where another machine could reach it.
    #[error(
        "BROKER_LISTEN beyond this machine needs a certificate: set BROKER_TLS_CERT_FILE, BROKER_TLS_KEY_FILE and BROKER_TLS_CLIENT_CA_FILE, or listen on 127.0.0.1"
    )]
    PlainBeyondLoopback,
    /// One file of the certificate without the others.
    #[error(
        "{0} is required: BROKER_TLS_CERT_FILE, BROKER_TLS_KEY_FILE and BROKER_TLS_CLIENT_CA_FILE go together"
    )]
    MissingTlsFile(&'static str),
    /// `KEY_SERVICE=fake` without `BROKER_ENV=development` or `test`.
    #[error(
        "KEY_SERVICE=fake keeps its root key on this disk: it starts only with BROKER_ENV=development or BROKER_ENV=test"
    )]
    FakeKeyService,
    /// `KEY_SERVICE=fake` on a binary built without the `fake-keys` feature: the release image.
    #[error(
        "KEY_SERVICE=fake is not in this build: the fake key service is compiled only with the `fake-keys` feature, never into the release image"
    )]
    FakeKeyServiceNotBuilt,
    /// A setting the chosen key service needs.
    #[error("{0} is required when KEY_SERVICE is set")]
    MissingKeySetting(&'static str),
    /// A key service setting that does not parse.
    #[error("{0} is malformed (see docs/key-service.md)")]
    BadKeySetting(&'static str),
    /// A probe target without a port, or no targets.
    #[error("{0} must be comma-separated host:port")]
    BadTarget(&'static str),
}

impl Config {
    /// Parses the server's settings. The token entries are taken out of `vars` and zeroized.
    ///
    /// # Errors
    ///
    /// The first setting that is missing or malformed.
    pub fn from_vars(vars: &mut BTreeMap<String, String>) -> Result<Self, ConfigError> {
        match vars.get("ROLE").map(String::as_str) {
            None | Some("broker") => {}
            Some("relay") => return Err(ConfigError::RelayRole),
            Some(_) => return Err(ConfigError::UnknownRole),
        }
        let current = take(vars, "BROKER_APP_TOKEN").ok_or(ConfigError::MissingToken)?;
        let next = take(vars, "BROKER_APP_TOKEN_NEXT");
        if current.len() < MIN_TOKEN_BYTES {
            return Err(ConfigError::ShortToken("BROKER_APP_TOKEN"));
        }
        if next.as_ref().is_some_and(|n| n.len() < MIN_TOKEN_BYTES) {
            return Err(ConfigError::ShortToken("BROKER_APP_TOKEN_NEXT"));
        }
        let tokens = AppTokens::new(current.as_bytes(), next.as_ref().map(|n| n.as_bytes()));
        let deny = list(vars.get("BROKER_DENY_CIDRS"))
            .map(|text| Cidr::from_str(text).map_err(|_| ConfigError::BadCidr))
            .collect::<Result<Vec<_>, _>>()?;
        let replica = ["POD_NAME", "HOSTNAME"]
            .iter()
            .find_map(|name| vars.get(*name).filter(|v| !v.is_empty()).cloned());
        let scratch = match vars.get("BROKER_SCRATCH_DIR").map(|v| v.trim()) {
            None | Some("") => PathBuf::from(DEFAULT_SCRATCH),
            Some(dir) => PathBuf::from(dir),
        };
        if !scratch.is_absolute() {
            return Err(ConfigError::BadScratch);
        }
        let mut limits = Limits::default();
        if let Some(text) = vars.get("BROKER_MAX_IN_FLIGHT") {
            limits.max_in_flight =
                within(text, 1, MAX_IN_FLIGHT).ok_or(ConfigError::BadInFlight)?;
        }
        if let Some(text) = vars.get("BROKER_MAX_BODY_BYTES_IN_FLIGHT") {
            limits.max_body_bytes_in_flight =
                within(text, BODY_MAX, MAX_BODY_BUDGET).ok_or(ConfigError::BadBodyBudget)?;
        }
        let vault = VaultConfig::from_vars(vars)?;
        let (listen, tls) = listen_from_vars(vars)?;
        Ok(Self {
            vault,
            listen,
            tls,
            port: port(vars, "PORT", 8443)?,
            metrics_port: port(vars, "METRICS_PORT", 9090)?,
            tokens,
            deny,
            replica,
            limits,
            scratch,
        })
    }
}

impl ProbeConfig {
    /// Parses the probe's settings.
    ///
    /// # Errors
    ///
    /// No targets, or a target or relay without a port.
    pub fn from_vars(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let targets: Vec<String> = list(vars.get("BROKER_PROBE_TARGETS"))
            .map(str::to_owned)
            .collect();
        if targets.is_empty() || !targets.iter().all(|t| has_port(t)) {
            return Err(ConfigError::BadTarget("BROKER_PROBE_TARGETS"));
        }
        let relay = vars
            .get("BROKER_PROBE_RELAY")
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());
        if relay.as_ref().is_some_and(|r| !has_port(r)) {
            return Err(ConfigError::BadTarget("BROKER_PROBE_RELAY"));
        }
        Ok(Self { targets, relay })
    }
}

fn take(vars: &mut BTreeMap<String, String>, name: &str) -> Option<Zeroizing<String>> {
    vars.remove(name)
        .map(Zeroizing::new)
        .filter(|value| !value.is_empty())
}

fn list(value: Option<&String>) -> impl Iterator<Item = &str> {
    value
        .map(String::as_str)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

/// `text` as a whole number from `low` to `high`.
fn within(text: &str, low: usize, high: usize) -> Option<usize> {
    usize::from_str(text.trim())
        .ok()
        .filter(|n| (low..=high).contains(n))
}

fn port(
    vars: &BTreeMap<String, String>,
    name: &'static str,
    default: u16,
) -> Result<u16, ConfigError> {
    match vars.get(name) {
        None => Ok(default),
        Some(text) => match u16::from_str(text.trim()) {
            Ok(port) if port > 0 => Ok(port),
            _ => Err(ConfigError::BadPort(name)),
        },
    }
}

/// `host:port` or `[v6]:port`, with a port from 1 to 65535.
fn has_port(target: &str) -> bool {
    target
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && u16::from_str(port).is_ok_and(|p| p > 0))
}
