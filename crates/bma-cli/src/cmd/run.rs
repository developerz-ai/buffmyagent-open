//! `buffmyagent run`: the daemon, in the foreground. Logs go to stderr; it stops on SIGINT,
//! SIGTERM or `stop` on its socket.

use bma_daemon::daemon::{Config, run as daemon};
use bma_types::Code;

use crate::cmd::common::{layout, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "run",
        usage: &["buffmyagent run                  run the helper daemon in the foreground"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `run`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let config = Config {
        layout: layout(env),
        socket: env.daemon_socket.clone(),
        options: bma_daemon::settings::options(),
    };
    match daemon(config).await {
        Ok(()) => exit::OK,
        Err(Code::HelperBusy) => {
            refused("another helper daemon already runs here", Code::HelperBusy)
        }
        Err(code) => refused("the daemon could not start", code),
    }
}
