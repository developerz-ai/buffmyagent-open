//! `bma-sidecar`: the cloud executor. The only file that reads the process environment, once.
//!
//! `bma-sidecar` serves the contract; `bma-sidecar probe-egress` checks the NetworkPolicy and
//! exits 0 only when every probe target is blocked (see `probe.rs`).
//!
//! Exit codes: 0 done, 1 the probe failed, 2 refused to start.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use bma_broker::{Broker, Direct, HickoryResolve, Profile, SafeFields, Trust};
#[cfg(feature = "fake-keys")]
use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::gcp::{BrokerHttp, GcpKeyService};
use bma_keysvc::{KeyService, system_clock};
use bma_sidecar::vault::sweep;
use bma_sidecar::{AppState, Config, KeyServiceConfig, ProbeConfig, Tls};
use bma_sidecar::{harden, probe, serve, tls, wiring};
use bma_types::contain;
use bma_vault::{OsRandom, Random};
use tokio::net::TcpListener;

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .fmt_fields(SafeFields)
        .with_writer(std::io::stderr)
        .try_init();
    // Its place, never its message: that could quote an answer or a statement.
    contain::install(|place| tracing::error!(at = %place, code = "panic", "internal error"));
    let mut vars: BTreeMap<String, String> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = harden::refuse_database_env(vars.keys().map(String::as_str))
        .and_then(|()| harden::refuse_root())
        .and_then(|()| harden::apply())
        .map(|applied| {
            if !applied.memory_locked {
                tracing::warn!("memory not locked: RLIMIT_MEMLOCK is limited or mlockall failed");
            }
        })
    {
        tracing::error!("{error}");
        return ExitCode::from(2);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            tracing::error!("refusing to start: no async runtime");
            return ExitCode::from(2);
        }
    };
    match args.as_slice() {
        [] => runtime.block_on(broker(&mut vars)),
        [command] if command == "probe-egress" => runtime.block_on(probe_egress(&vars)),
        _ => {
            tracing::error!("usage: bma-sidecar [probe-egress]");
            ExitCode::from(2)
        }
    }
}

async fn broker(vars: &mut BTreeMap<String, String>) -> ExitCode {
    let config = match Config::from_vars(vars) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!("refusing to start: {error}");
            return ExitCode::from(2);
        }
    };
    let contract_tls = match config.tls.clone().map(Tls::open).transpose() {
        Ok(tls) => tls.map(Arc::new),
        Err(error) => {
            tracing::error!("refusing to start: {error}");
            return ExitCode::from(2);
        }
    };
    let (resolver, trust) = match (HickoryResolve::from_system(), Trust::bundled()) {
        (Ok(resolver), Ok(trust)) => (resolver, trust),
        (Err(code), _) | (_, Err(code)) => {
            tracing::error!(
                code = code.as_str(),
                "refusing to start: resolver or trust roots"
            );
            return ExitCode::from(2);
        }
    };
    let op = match wiring::op_source(Path::new(wiring::OP_PATH), &config.scratch) {
        Ok(op) => op,
        Err(error) => {
            tracing::error!("refusing to start: {error}");
            return ExitCode::from(2);
        }
    };
    let replica = config.replica.clone().unwrap_or_else(random_replica);
    let broker = Broker {
        resolver: Arc::new(resolver),
        connect: Arc::new(Direct),
        trust,
        profile: Profile::Cloud {
            deny: config.deny.clone(),
        },
    };
    let vault = match &config.vault {
        None => {
            tracing::info!("managed vault: off (KEY_SERVICE is not set)");
            None
        }
        Some(settings) => match key_service(&settings.service, &broker) {
            Ok(keys) => match wiring::vault(keys, settings.entry.clone()) {
                Ok(vault) => Some(vault),
                Err(error) => {
                    tracing::error!("refusing to start: {error}");
                    return ExitCode::from(2);
                }
            },
            Err(error) => {
                tracing::error!(
                    code = error.code().as_str(),
                    "refusing to start: key service settings"
                );
                return ExitCode::from(2);
            }
        },
    };
    let parts = wiring::parts(broker, op, replica.clone(), vault.clone());
    let exec = wiring::executor(parts, vault.clone());
    let state = AppState::with_vault(exec, config.tokens.clone(), config.limits, vault.clone());
    // Once a minute, for as long as the replica serves: keys past their time leave memory, and
    // the replica whose turn it is sweeps what no pointer names.
    let sweeper = vault.map(|vault| tokio::spawn(sweep::every_minute(vault, Box::new(OsRandom))));
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let (listener, metrics) = match (
        TcpListener::bind(SocketAddr::new(config.listen, config.port)).await,
        TcpListener::bind(SocketAddr::new(any, config.metrics_port)).await,
    ) {
        (Ok(listener), Ok(metrics)) => (listener, metrics),
        _ => {
            tracing::error!(
                port = config.port,
                metrics_port = config.metrics_port,
                "cannot listen"
            );
            return ExitCode::from(2);
        }
    };
    if contract_tls.is_none() {
        tracing::warn!("no certificate: plain HTTP, for this machine only");
    }
    tracing::info!(listen = %config.listen, port = config.port, tls = contract_tls.is_some(), metrics_port = config.metrics_port, replica = %replica, "serving");
    let renewal = contract_tls
        .clone()
        .map(|held| tokio::spawn(held.watch(tls::RENEW_EVERY)));
    let stopped = serve::serve(
        state.clone(),
        listener,
        contract_tls,
        metrics,
        serve::signal(),
        serve::DRAIN,
    )
    .await;
    for task in [sweeper, renewal].into_iter().flatten() {
        task.abort();
    }
    // The last reference: the executor and its value cache are dropped, and zeroized, here.
    drop(state);
    tracing::info!(drained = stopped == serve::Stopped::Drained, "stopped");
    ExitCode::SUCCESS
}

/// The key service the settings name. The Google adapter calls through a broker bound to its
/// four hosts, on this runtime; the vault calls it from the blocking pool only.
fn key_service(
    service: &KeyServiceConfig,
    broker: &Broker,
) -> Result<Arc<dyn KeyService>, bma_keysvc::KeyError> {
    Ok(match service {
        #[cfg(feature = "fake-keys")]
        KeyServiceConfig::Fake(dir) => {
            // On every start: a development overlay that reached production must be seen.
            tracing::warn!(
                "KEY_SERVICE=fake: the root key is a file on this disk. Development and tests only"
            );
            Arc::new(FakeKeyService::open(dir, system_clock())?)
        }
        // The settings already refused it (`key_config.rs`): this build has no fake.
        #[cfg(not(feature = "fake-keys"))]
        KeyServiceConfig::Fake(_) => return Err(bma_keysvc::KeyError::Invalid),
        KeyServiceConfig::Gcp(config) => {
            let http = BrokerHttp::new(broker.clone(), tokio::runtime::Handle::current(), config)?;
            Arc::new(GcpKeyService::new(
                config.clone(),
                Arc::new(http),
                system_clock(),
            )?)
        }
    })
}

/// `replica-` and 16 hex characters, when neither `POD_NAME` nor `HOSTNAME` names this replica.
fn random_replica() -> String {
    let mut bytes = [0u8; 8];
    if OsRandom.fill(&mut bytes).is_err() {
        return format!("replica-pid{}", std::process::id());
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("replica-{hex}")
}

async fn probe_egress(vars: &BTreeMap<String, String>) -> ExitCode {
    let config = match ProbeConfig::from_vars(vars) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!("probe-egress: {error}");
            return ExitCode::from(2);
        }
    };
    let report = probe::run(&config, probe::CONNECT_TIMEOUT).await;
    for (target, reach) in &report.targets {
        tracing::info!(target = %target, reach = reach.as_str(), "probe target");
    }
    if let Some((relay, reach)) = &report.relay {
        tracing::info!(relay = %relay, reach = reach.as_str(), "probe relay");
    }
    if report.passed() {
        tracing::info!("egress probe passed: every target is blocked");
        ExitCode::SUCCESS
    } else {
        tracing::error!(
            "egress probe failed: a target connected or did not resolve, or the relay did not connect"
        );
        ExitCode::from(1)
    }
}
