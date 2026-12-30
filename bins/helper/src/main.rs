//! `buffmyagent`, the desktop helper. The only place that reads the environment: it builds
//! [`bma_cli::Env`], sends every log line to stderr (stdout belongs to the MCP protocol) and, for
//! the daemon, to its local log files, and runs the command.
//!
//! | Variable | Default |
//! |---|---|
//! | `BMA_ORIGIN` | `https://buffmyagent.com` |
//! | `BMA_CONFIG_DIR` | `$XDG_CONFIG_HOME/buffmyagent`, `~/.config/buffmyagent`; `~/Library/Application Support/BuffMyAgent` on macOS; `%APPDATA%\BuffMyAgent` on Windows |
//! | `BMA_STATE_DIR` | `$XDG_STATE_HOME/buffmyagent`, `~/.local/state/buffmyagent`; `<config dir>/state` on macOS; `%LOCALAPPDATA%\buffmyagent` on Windows |
//! | `BMA_DAEMON_SOCKET` | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock`, else `daemon.sock` in the state directory; where that path is too long for a socket, one in `/tmp/buffmyagent-<uid>` (`bma_daemon::ipc::default_socket`, `docs/daemon-socket.md`) |
//! | `BMA_LOG` | `warn`; one of `error`, `warn`, `info`, `debug`, `trace` |
//! | `PATH` | where `op` and `bws` are looked for, and the runners of a stdio MCP server (`node`, `npm`, `uv`, `docker`); also the `PATH` such a server starts with |
//! | `LANG` | handed to a stdio MCP server when set |
//! | `BMA_RUN_HANDLE` | set inside a helper run: a command that widens what the helper may do refuses |
//!
//! A debug build also reads `BMA_TEST_CA_PEM` (a PEM file of test roots: the control plane may
//! then be on loopback), `BMA_TEST_LINK` (a `ws://` loopback tunnel URL) and
//! `BMA_TEST_KEEP_DUMPABLE` (skip `PR_SET_DUMPABLE` 0, so a test can read the daemon's `/proc`),
//! for the end-to-end tests against a fake cloud. That code is under `cfg(debug_assertions)`: a release binary has
//! neither the reads nor `bma_daemon::Net::for_tests` (`tests/release_has_no_test_net.rs`).

use std::path::PathBuf;

use bma_cli::Env;
use bma_types::contain;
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
    let runtime = var("XDG_RUNTIME_DIR").map(PathBuf::from);
    bma_daemon::ipc::default_socket(runtime.as_deref(), state)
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

/// Whose machine this is, for the rules a local server starts under (`105/12`). Without a home
/// nothing can be kept from a server, and none starts.
fn person(env: &Env) -> Option<bma_mcphost::Person> {
    #[cfg(unix)]
    let runtime = Some(format!("/run/user/{}", rustix::process::getuid().as_raw()).into());
    #[cfg(not(unix))]
    let runtime = None;
    let mut helper = vec![env.config_dir.clone(), env.state_dir.clone()];
    // The folder the helper makes for its socket. One the person named may be any folder of theirs.
    if var("BMA_DAEMON_SOCKET").is_none() {
        helper.extend(env.daemon_socket.parent().map(PathBuf::from));
    }
    Some(bma_mcphost::Person {
        home: env.home.clone()?,
        runtime,
        helper,
        keys: vec![env.config_dir.clone()],
    })
}

/// The stdio MCP host's machine facts (`105/09`). The trampoline is this executable (it routes
/// `bma_proc::trampoline::COMMAND`); `PATH` is where runner programs are looked for. What may run
/// is each enrolment's own `stdio.json` (runners on, `binary` directories, approved pins), written
/// by `buffmyagent stdio` and read by the host on every message: every runner is off until a
/// person turns it on there. Without our own path the host stays unconfigured and refuses every
/// server.
fn configure_mcphost(person: Option<bma_mcphost::Person>) {
    let Ok(trampoline) = std::env::current_exe() else {
        tracing::warn!("own executable unknown: stdio MCP servers are off");
        return;
    };
    let child_path = std::env::var_os("PATH").unwrap_or_default();
    let mut config = bma_mcphost::Config::new(trampoline, cli_dirs(), child_path);
    config.lang = std::env::var_os("LANG").filter(|lang| !lang.is_empty());
    config.person = person;
    bma_mcphost::configure(config);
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

/// The result handle store's local bounds (`105/10`), each optional: `BMA_HANDLE_TTL_SECONDS`
/// (60 to 604800), `BMA_HANDLE_ENROLMENT_MIB` (64 to 16384), `BMA_HANDLE_MAX_MIB` (1 to 256, at
/// most the enrolment's). `None` for a value that is not a number or out of range.
fn handle_settings() -> Option<bma_handles::Settings> {
    const MIB: u64 = bma_handles::settings::MIB;
    let default = bma_handles::Settings::default();
    let number = |name: &str, fallback: u64| -> Option<u64> {
        var(name).map_or(Some(fallback), |value| value.parse().ok())
    };
    let ttl = number("BMA_HANDLE_TTL_SECONDS", default.ttl_seconds())?;
    let enrolment = number("BMA_HANDLE_ENROLMENT_MIB", default.enrolment_bytes() / MIB)?;
    let handle = number("BMA_HANDLE_MAX_MIB", default.handle_bytes() / MIB)?;
    bma_handles::Settings::new(ttl, enrolment.checked_mul(MIB)?, handle.checked_mul(MIB)?).ok()
}

#[cfg(debug_assertions)]
fn options() -> Option<bma_daemon::Options> {
    Some(bma_daemon::Options {
        net: net(),
        cli_dirs: cli_dirs(),
        handles: handle_settings()?,
        keep_dumpable: var("BMA_TEST_KEEP_DUMPABLE").is_some(),
    })
}

#[cfg(not(debug_assertions))]
fn options() -> Option<bma_daemon::Options> {
    Some(bma_daemon::Options {
        net: net(),
        cli_dirs: cli_dirs(),
        handles: handle_settings()?,
    })
}

/// A panic's line on stderr and in the local log (`105/14`): its place, never its message, which
/// could quote what the helper was working on. No crash reporter: nothing is sent.
fn report_panic(place: &str) {
    eprintln!("buffmyagent: internal error at {place}");
    tracing::error!(target: "bma.panic", at = %place, code = "panic", "internal error");
}

fn main() {
    // First, for every way this program runs: daemon, shim, command, trampoline.
    contain::install(report_panic);
    // A run's trampoline (`105/11`): a new session, then the program. It starts no runtime and
    // no logging, and reads nothing from the environment.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if raw
        .first()
        .is_some_and(|first| first == bma_proc::trampoline::COMMAND)
    {
        std::process::exit(bma_proc::trampoline::run(&raw));
    }
    serve();
}

/// Log lines go to stderr through `SafeFields`; the daemon (`run`) also writes them to its local
/// log files through `bma_control::FileLogs` (`105/14`), at `info` or finer when `BMA_LOG` is.
/// The file layer writes on a thread of its own; the answer flushes it before the process exits.
fn install_logging(state_dir: &std::path::Path, daemon: bool) -> Option<bma_control::LogFlush> {
    use tracing_subscriber::Layer;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::layer::SubscriberExt;
    let stderr = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .fmt_fields(bma_broker::SafeFields)
        .with_filter(LevelFilter::from_level(level()));
    let files = daemon.then(|| bma_control::FileLogs::new(state_dir));
    let flush = files.as_ref().map(bma_control::FileLogs::flusher);
    let files = files.map(|files| {
        let file_level = LevelFilter::from_level(level()).max(LevelFilter::INFO);
        files.with_filter(file_level)
    });
    let subscriber = tracing_subscriber::registry().with(stderr).with(files);
    let _ = tracing::subscriber::set_global_default(subscriber);
    flush
}

/// How long the exit waits for the log lines still queued.
const LOG_FLUSH: std::time::Duration = std::time::Duration::from_secs(2);

#[tokio::main]
async fn serve() {
    let state_dir = state_dir();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let logs = install_logging(&state_dir, args.first().is_some_and(|first| first == "run"));
    tracing::trace!(capabilities = CAPABILITIES.len(), "linked");
    let Some(options) = options() else {
        tracing::error!(
            "a BMA_HANDLE_* setting is not a number or is out of range (X_HELPER_ENROLMENT_INVALID)"
        );
        if let Some(logs) = logs {
            let _ = logs.flush(LOG_FLUSH);
        }
        std::process::exit(bma_cli::exit::REFUSED);
    };
    bma_daemon::settings::install(options);
    let env = Env {
        origin: var("BMA_ORIGIN").unwrap_or_else(|| DEFAULT_ORIGIN.to_owned()),
        config_dir: config_dir(),
        daemon_socket: daemon_socket(&state_dir),
        state_dir,
        home: var("HOME").map(PathBuf::from),
        in_run: var("BMA_RUN_HANDLE").is_some(),
    };
    configure_mcphost(person(&env));
    tracing::debug!(origin = %env.origin, "starting");
    let status = bma_cli::run(&args, &env).await;
    if let Some(logs) = logs {
        let _ = logs.flush(LOG_FLUSH);
    }
    std::process::exit(status);
}
