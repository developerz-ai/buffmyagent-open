//! The runner behind `bin/keysvc-smoke`: [`bma_keysvc::smoke`] against the fake or the Google
//! adapter. Everything comes as arguments, which the script builds from its own environment;
//! nothing here reads an environment variable.
//!
//! ```text
//! keysvc_smoke --fake <dir> --prefix <smoke/x/>
//! keysvc_smoke --gcp --project P --location L --key-ring R --key K --bucket B \
//!     --audience A --token-file F [--impersonate SA] [--object-prefix X/] --prefix <smoke/x/>
//! ```
//!
//! Exit 0 when every check passed, 1 when one did not, 2 on bad usage (settings missing or
//! invalid), 75 when this machine cannot run the check (no DNS resolver, no trust store, no
//! runtime): a network fault never reads as a typo.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bma_broker::{Broker, Direct, HickoryResolve, Profile, Trust};
use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::gcp::{BrokerHttp, GcpConfig, GcpKeyService};
use bma_keysvc::{KeyService, Outcome, smoke, system_clock};

const FLAGS: &[&str] = &[
    "--fake",
    "--project",
    "--location",
    "--key-ring",
    "--key",
    "--bucket",
    "--audience",
    "--token-file",
    "--impersonate",
    "--object-prefix",
    "--prefix",
];

fn parse(args: &[String]) -> Option<(bool, HashMap<&str, String>)> {
    let mut gcp = false;
    let mut values = HashMap::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if flag == "--gcp" {
            gcp = true;
            continue;
        }
        let known = FLAGS.iter().find(|f| **f == flag.as_str())?;
        values.insert(*known, rest.next()?.clone());
    }
    Some((gcp, values))
}

/// Why the Google adapter did not start.
enum Startup {
    /// A setting is missing or invalid: usage, exit 2.
    Settings,
    /// The machine cannot run it: exit 75.
    Environment(&'static str),
}

fn gcp(
    values: &HashMap<&str, String>,
    runtime: &tokio::runtime::Runtime,
) -> Result<GcpKeyService, Startup> {
    let get = |flag: &str| values.get(flag).cloned().ok_or(Startup::Settings);
    let config = GcpConfig {
        project: get("--project")?,
        location: get("--location")?,
        key_ring: get("--key-ring")?,
        key: get("--key")?,
        bucket: get("--bucket")?,
        audience: get("--audience")?,
        token_file: PathBuf::from(get("--token-file")?),
        impersonate: values.get("--impersonate").cloned(),
        object_prefix: values.get("--object-prefix").cloned().unwrap_or_default(),
    };
    let resolver = HickoryResolve::from_system()
        .map_err(|_| Startup::Environment("the system DNS resolver could not be read"))?;
    let trust =
        Trust::bundled().map_err(|_| Startup::Environment("the trust store did not load"))?;
    let broker = Broker {
        resolver: Arc::new(resolver),
        connect: Arc::new(Direct),
        trust,
        profile: Profile::Cloud { deny: Vec::new() },
    };
    let http = BrokerHttp::new(broker, runtime.handle().clone(), &config)
        .map_err(|_| Startup::Settings)?;
    GcpKeyService::new(config, Arc::new(http), system_clock()).map_err(|_| Startup::Settings)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut err = std::io::stderr();
    let mut out = std::io::stdout();
    let usage = "usage: keysvc_smoke (--fake <dir> | --gcp --project .. --location .. --key-ring .. \
                 --key .. --bucket .. --audience .. --token-file .. [--impersonate ..] \
                 [--object-prefix ..]) --prefix <smoke/x/>";
    let Some((use_gcp, values)) = parse(&args) else {
        let _ = writeln!(err, "{usage}");
        return ExitCode::from(2);
    };
    let Some(prefix) = values.get("--prefix") else {
        let _ = writeln!(err, "{usage}");
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            let _ = writeln!(err, "keysvc_smoke: the async runtime did not start");
            return ExitCode::from(75);
        }
    };
    let service: Box<dyn KeyService> = match (use_gcp, values.get("--fake")) {
        (true, None) => match gcp(&values, &runtime) {
            Ok(service) => Box::new(service),
            Err(Startup::Settings) => {
                let _ = writeln!(
                    err,
                    "keysvc_smoke: the Google adapter's settings are incomplete or invalid\n{usage}"
                );
                return ExitCode::from(2);
            }
            Err(Startup::Environment(what)) => {
                let _ = writeln!(err, "keysvc_smoke: {what}");
                return ExitCode::from(75);
            }
        },
        (false, Some(dir)) => match FakeKeyService::open(&PathBuf::from(dir), system_clock()) {
            Ok(service) => Box::new(service),
            Err(error) => {
                let _ = writeln!(err, "keysvc_smoke: {error} ({})", error.code());
                return ExitCode::from(1);
            }
        },
        _ => {
            let _ = writeln!(err, "{usage}");
            return ExitCode::from(2);
        }
    };
    // The trait blocks. `main` is not one of the runtime's threads, so blocking here is allowed.
    let report = match smoke(service.as_ref(), prefix) {
        Ok(report) => report,
        Err(error) => {
            let _ = writeln!(err, "keysvc_smoke: {error} ({})", error.code());
            return ExitCode::from(2);
        }
    };
    if let Some(root) = report.root {
        let _ = writeln!(out, "keysvc-smoke: root key version {}", root.0);
    }
    for step in &report.steps {
        let line = match &step.outcome {
            Outcome::Passed => format!("ok   {}", step.name),
            Outcome::Wrong(what) => format!("FAIL {}: {what}", step.name),
            Outcome::Failed(error) => format!("FAIL {}: {error} ({})", step.name, error.code()),
        };
        let _ = writeln!(out, "keysvc-smoke: {line}");
    }
    if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
