//! `buffmyagent`, the desktop helper. The only place that reads the environment: it builds
//! [`bma_cli::Env`], sends every log line to stderr (stdout belongs to the MCP protocol), and runs
//! the command.
//!
//! | Variable | Default |
//! |---|---|
//! | `BMA_ORIGIN` | `https://buffmyagent.com` |
//! | `BMA_CONFIG_DIR` | `$XDG_CONFIG_HOME/buffmyagent`, `~/.config/buffmyagent`; `~/Library/Application Support/BuffMyAgent` on macOS; `%APPDATA%\BuffMyAgent` on Windows |
//! | `BMA_STATE_DIR` | `$XDG_STATE_HOME/buffmyagent`, `~/.local/state/buffmyagent`; `<config dir>/state` on macOS; `%LOCALAPPDATA%\buffmyagent` on Windows |
//! | `BMA_DAEMON_SOCKET` | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock`, else `daemon.sock` in the state directory |
//! | `BMA_LOG` | `warn`; one of `error`, `warn`, `info`, `debug`, `trace` |
//! | `PATH` | where `op` and `bws` are looked for |
//!
//! A debug build also reads `BMA_TEST_CA_PEM` (a PEM file of test roots: the control plane may
//! then be on loopback), `BMA_TEST_LINK` (a `ws://` loopback tunnel URL) and
//! `BMA_TEST_KEEP_DUMPABLE` (skip `PR_SET_DUMPABLE` 0, so a test can read the daemon's `/proc`),
//! for the end-to-end tests against a fake cloud. That code is under `cfg(debug_assertions)`: a release binary has
//! neither the reads nor `bma_daemon::Net::for_tests` (`tests/release_has_no_test_net.rs`).

use std::path::PathBuf;

use bma_cli::Env;
use tracing::Level;

const DEFAULT_ORIGIN: &str = "https://buffmyagent.com";

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn state_dir() -> PathBuf {
    if let Some(dir) = var("BMA_STATE_DIR") {
        return PathBuf::from(dir);
    }
    // macOS: `state/` inside the config folder (105/06's layout), never the config folder itself,
    // which a case-insensitive disk would make one folder with the enrolments.
    if cfg!(target_os = "macos") {
        return config_dir().join("state");
    }
    let home = || {
        var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    };
    let base = if cfg!(windows) {
        var("LOCALAPPDATA").map_or_else(home, PathBuf::from)
    } else {
        var("XDG_STATE_HOME").map_or_else(|| home().join(".local/state"), PathBuf::from)
    };
    base.join("buffmyagent")
}

fn config_dir() -> PathBuf {
    if let Some(dir) = var("BMA_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    let home = || {
        var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    };
    if cfg!(windows) {
        var("APPDATA")
            .map_or_else(home, PathBuf::from)
            .join("BuffMyAgent")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/BuffMyAgent")
    } else {
        var("XDG_CONFIG_HOME")
            .map_or_else(|| home().join(".config"), PathBuf::from)
            .join("buffmyagent")
    }
}

fn daemon_socket(state: &std::path::Path) -> PathBuf {
    if let Some(path) = var("BMA_DAEMON_SOCKET") {
        return PathBuf::from(path);
    }
    match var("XDG_RUNTIME_DIR") {
        Some(dir) => PathBuf::from(dir).join("buffmyagent/daemon.sock"),
        None => state.join("daemon.sock"),
    }
}

fn level() -> Level {
    match var("BMA_LOG").as_deref() {
        Some("error") => Level::ERROR,
        Some("info") => Level::INFO,
        Some("debug") => Level::DEBUG,
        Some("trace") => Level::TRACE,
        _ => Level::WARN,
    }
}

/// Names every capability crate, so the linker keeps each one's registration.
const CAPABILITIES: &[&str] = &[
    bma_control::CAPABILITY,
    bma_dbbridge::CAPABILITY,
    bma_egress::CAPABILITY,
    bma_handles::CAPABILITY,
    bma_mcphost::CAPABILITY,
    bma_paths::CAPABILITY,
    bma_proc::CAPABILITY,
    bma_sandbox::CAPABILITY,
    bma_update::CAPABILITY,
];

fn cli_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(debug_assertions)]
fn net() -> bma_daemon::Net {
    let Some(pem) = var("BMA_TEST_CA_PEM") else {
        return bma_daemon::Net::production();
    };
    let link = var("BMA_TEST_LINK");
    std::fs::read(pem)
        .ok()
        .and_then(|pem| bma_daemon::Net::for_tests(&pem, link.as_deref()).ok())
        .unwrap_or_else(bma_daemon::Net::production)
}

#[cfg(not(debug_assertions))]
fn net() -> bma_daemon::Net {
    bma_daemon::Net::production()
}

#[cfg(debug_assertions)]
fn options() -> bma_daemon::Options {
    bma_daemon::Options {
        net: net(),
        cli_dirs: cli_dirs(),
        keep_dumpable: var("BMA_TEST_KEEP_DUMPABLE").is_some(),
    }
}

#[cfg(not(debug_assertions))]
fn options() -> bma_daemon::Options {
    bma_daemon::Options {
        net: net(),
        cli_dirs: cli_dirs(),
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(level())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .fmt_fields(bma_broker::SafeFields)
        .init();
    tracing::trace!(capabilities = CAPABILITIES.len(), "linked");
    bma_daemon::settings::install(options());
    let state_dir = state_dir();
    let env = Env {
        origin: var("BMA_ORIGIN").unwrap_or_else(|| DEFAULT_ORIGIN.to_owned()),
        config_dir: config_dir(),
        daemon_socket: daemon_socket(&state_dir),
        state_dir,
    };
    tracing::debug!(origin = %env.origin, "starting");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let status = bma_cli::run(&args, &env).await;
    std::process::exit(status);
}
