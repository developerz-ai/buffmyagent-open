//! `buffmyagent version`: the helper's version.

use crate::cmd::common::out;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "version",
        usage: &["buffmyagent version              print the helper's version"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `version`.
pub async fn run(args: &[&str], _env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    out(&format!(
        "buffmyagent {}",
        bma_daemon::hello::HELPER_VERSION
    ));
    exit::OK
}
