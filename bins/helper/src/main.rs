//! `buffmyagent`, the desktop helper. The only place that reads the environment: it builds
//! [`bma_cli::Env`], sends every log line to stderr (stdout belongs to the MCP protocol), and runs
//! the command.
//!
//! | Variable | Default |
//! |---|---|
//! | `BMA_ORIGIN` | `https://buffmyagent.com` |
//! | `BMA_STATE_DIR` | `$XDG_STATE_HOME/buffmyagent`, `~/.local/state/buffmyagent`; `~/Library/Application Support/buffmyagent` on macOS; `%LOCALAPPDATA%\buffmyagent` on Windows |
//! | `BMA_DAEMON_SOCKET` | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock`, else `daemon.sock` in the state directory |
//! | `BMA_LOG` | `warn`; one of `error`, `warn`, `info`, `debug`, `trace` |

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
    let home = || {
        var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    };
    let base = if cfg!(windows) {
        var("LOCALAPPDATA").map_or_else(home, PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support")
    } else {
        var("XDG_STATE_HOME").map_or_else(|| home().join(".local/state"), PathBuf::from)
    };
    base.join("buffmyagent")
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

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(level())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let state_dir = state_dir();
    let env = Env {
        origin: var("BMA_ORIGIN").unwrap_or_else(|| DEFAULT_ORIGIN.to_owned()),
        daemon_socket: daemon_socket(&state_dir),
        state_dir,
    };
    tracing::debug!(origin = %env.origin, "starting");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let status = bma_cli::run(&args, &env).await;
    std::process::exit(status);
}
