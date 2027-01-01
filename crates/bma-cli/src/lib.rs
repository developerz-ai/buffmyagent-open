//! The helper's command tree. The binary (`bins/helper`, command `buffmyagent`) reads the
//! environment into [`Env`] and hands the arguments to [`run`]; nothing here reads the
//! environment itself.
//!
//! One file per top-level command under `cmd/`, found at link time: a new command adds its file,
//! one `mod` line in `cmd/mod.rs`, and submits a [`Command`]. Nothing else lists it.
//!
//! ```ignore
//! inventory::submit! { crate::Command {
//!     name: "version",
//!     usage: &["buffmyagent version                print the version"],
//!     run: |args, env| Box::pin(run(args, env)),
//! } }
//! ```

pub mod cmd;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

// The registry macro expands to this crate's own path for the collector.
#[doc(hidden)]
pub use inventory;

/// What the binary read from the environment.
#[derive(Clone, Debug)]
pub struct Env {
    /// The control plane, `https://host[:port]` (`BMA_ORIGIN`).
    pub origin: String,
    /// What a person set up on this machine: one directory per enrolment. Never a secret.
    pub config_dir: PathBuf,
    /// Where the helper keeps its state on this machine: logs, handles, lock files. Never a
    /// secret in the clear.
    pub state_dir: PathBuf,
    /// The daemon's local socket.
    pub daemon_socket: PathBuf,
    /// The person's home directory (`HOME`), when known: never bound as a workspace, wherever
    /// the config and state directories are.
    pub home: Option<PathBuf>,
    /// This command runs inside a helper run (`BMA_RUN_HANDLE` is set): a command that widens
    /// what the helper may do refuses (`cmd::confirm`).
    pub in_run: bool,
}

/// Exit statuses.
pub mod exit {
    /// Done.
    pub const OK: i32 = 0;
    /// Refused: the code is on stderr.
    pub const REFUSED: i32 = 1;
    /// The command line is wrong.
    pub const USAGE: i32 = 2;
    /// `run --service`: another program is at this one's path now, and the service should start it.
    pub const RESTART: i32 = 3;
    /// `service start`: there is nothing to start yet. The install script goes on to `enroll`.
    pub const NOTHING_ENROLLED: i32 = 4;
}

/// A command's run: the words after its name, and the environment.
pub type Run = for<'a> fn(&'a [&'a str], &'a Env) -> Pin<Box<dyn Future<Output = i32> + Send + 'a>>;

/// One top-level command.
pub struct Command {
    /// The first word: `mcp`, `status`.
    pub name: &'static str,
    /// Its lines of the usage text, each `buffmyagent <form>  <what it does>`.
    pub usage: &'static [&'static str],
    /// Runs it and returns the exit status.
    pub run: Run,
}

inventory::collect!(Command);

/// Every command linked in, by name.
#[must_use]
pub fn commands() -> Vec<&'static Command> {
    let mut all: Vec<_> = inventory::iter::<Command>.into_iter().collect();
    all.sort_by_key(|command| command.name);
    all
}

/// What `buffmyagent` prints for a command line it does not know.
#[must_use]
pub fn usage() -> String {
    let mut text = String::from("usage:");
    for line in commands().iter().flat_map(|command| command.usage) {
        text.push_str("\n  ");
        text.push_str(line);
    }
    text
}

/// Runs the command `args` names (the program name excluded). Returns the exit status.
pub async fn run(args: &[String], env: &Env) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let found = args
        .split_first()
        .and_then(|(name, rest)| Some((commands().into_iter().find(|c| c.name == *name)?, rest)));
    match found {
        Some((command, rest)) => (command.run)(rest, env).await,
        None => {
            eprintln!("{}", usage());
            exit::USAGE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_has_one_name_and_says_what_it_does() {
        let all = commands();
        assert!(all.iter().any(|command| command.name == "mcp"));
        for pair in all.windows(2) {
            assert_ne!(pair[0].name, pair[1].name, "two commands share a name");
        }
        for command in &all {
            assert!(!command.usage.is_empty(), "{} has no usage", command.name);
            for line in command.usage {
                let form = format!("buffmyagent {}", command.name);
                assert!(line.starts_with(&form), "{line}");
            }
        }
        assert!(usage().starts_with("usage:\n  buffmyagent "));
    }
}
