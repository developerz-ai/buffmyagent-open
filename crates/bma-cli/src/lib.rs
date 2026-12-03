//! The helper's command tree. The binary (`bins/helper`, command `buffmyagent`) reads the
//! environment into [`Env`] and hands the arguments to [`run`]; nothing here reads the
//! environment itself.
//!
//! | Command | Module |
//! |---|---|
//! | `buffmyagent mcp`, `mcp --run <handle>`, `mcp login`, `mcp logout` | [`cmd::mcp`] (105/08) |
//!
//! Slice 06 adds the daemon's commands and the capability registry beside these, one file per
//! command under `cmd/`.

pub mod cmd;

use std::path::PathBuf;

/// What the binary read from the environment.
#[derive(Clone, Debug)]
pub struct Env {
    /// The control plane, `https://host[:port]` (`BMA_ORIGIN`).
    pub origin: String,
    /// Where the helper keeps its state on this machine: lock files, never a secret.
    pub state_dir: PathBuf,
    /// The daemon's local socket.
    pub daemon_socket: PathBuf,
}

/// Exit statuses.
pub mod exit {
    /// Done.
    pub const OK: i32 = 0;
    /// Refused: the code is on stderr.
    pub const REFUSED: i32 = 1;
    /// The command line is wrong.
    pub const USAGE: i32 = 2;
}

/// What `buffmyagent` prints for a command line it does not know.
pub const USAGE: &str = "usage:
  buffmyagent mcp                 serve MCP on stdio for a desktop client
  buffmyagent mcp login           sign this machine in, in the browser
  buffmyagent mcp logout          sign this machine out
  buffmyagent mcp --run <handle>  serve MCP on stdio inside a headless run";

/// Runs the command `args` names (the program name excluded). Returns the exit status.
pub async fn run(args: &[String], env: &Env) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["mcp", rest @ ..] => cmd::mcp::run(rest, env).await,
        _ => {
            eprintln!("{USAGE}");
            exit::USAGE
        }
    }
}
