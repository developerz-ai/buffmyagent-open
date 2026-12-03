//! `buffmyagent status`: every enrolment with its tunnel, pause and requests in flight. With the
//! daemon down it says so and lists the enrolments on this machine.

use serde_json::Value;

use crate::cmd::common::{layout, out};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "status",
        usage: &["buffmyagent status               show each enrolment and its connection"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// One line per enrolment of a daemon's `status` answer.
#[must_use]
pub fn lines(answer: &Value) -> Vec<String> {
    let rows = answer["enrolments"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return vec!["no enrolment: run `buffmyagent enroll`".to_owned()];
    }
    rows.iter()
        .map(|row| match row["error"].as_str() {
            Some(code) => format!("{}  not open ({code})", row["org"].as_str().unwrap_or("?")),
            None => format!(
                "{}  tunnel {}  {}  in flight {}",
                row["org"].as_str().unwrap_or("?"),
                row["tunnel"].as_str().unwrap_or("?"),
                if row["paused"] == Value::Bool(true) {
                    "paused"
                } else {
                    "running"
                },
                row["in_flight"].as_u64().unwrap_or(0),
            ),
        })
        .collect()
}

/// Runs `status`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    match bma_daemon::ipc::ask(&env.daemon_socket, "status").await {
        Ok(answer) => {
            for line in lines(&answer) {
                out(&line);
            }
        }
        Err(_) => {
            out("the helper daemon is not running: start it with `buffmyagent run`");
            for slug in layout(env).enrolled().unwrap_or_default() {
                out(&format!("{slug}  enrolled, offline"));
            }
        }
    }
    exit::OK
}
