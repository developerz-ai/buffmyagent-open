//! `buffmyagent status`: every enrolment with its tunnel, pause and requests in flight, and, where
//! local servers may run, how far they are kept from what is the person's. With the daemon down it
//! says so and lists the enrolments on this machine. A daemon that runs and could not be asked is
//! not called down.

use std::sync::OnceLock;

use bma_daemon::ipc::Unanswered;
use bma_mcphost::local::Local;
use serde_json::Value;

use crate::cmd::common::{ask_daemon, layout, out, unanswered};
use crate::cmd::stdio::install_key;
use crate::cmd::{stdio_mode, stdio_reach, stdio_stands::Here};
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

/// How far the local servers of enrolment `slug` are kept from what is the person's, and which of
/// them may do more: every time, not only when it was agreed to. Nothing while no server may run.
/// `here` is this machine, once it was looked at.
async fn servers(env: &Env, slug: &str, here: &OnceLock<Here>) -> Vec<String> {
    install_key(env, Some(slug)).await;
    let settings = layout(env)
        .dirs(slug)
        .and_then(|dirs| Local::load(&dirs.enrolment).ok())
        .filter(|settings| !settings.runners().is_empty());
    let Some(settings) = settings else {
        return Vec::new();
    };
    let here = here.get_or_init(|| Here::look(env));
    let asked = stdio_mode::asked(env, slug);
    let mut lines = vec![here.stands(&settings)];
    lines.extend(stdio_reach::exceptions(&settings));
    lines.extend(stdio_mode::lines(here, &settings, &asked));
    lines.extend(stdio_reach::containers(&settings, &asked));
    lines
}

/// Runs `status`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    match ask_daemon(env, "status").await {
        Ok(answer) => {
            for line in lines(&answer) {
                out(&line);
            }
        }
        Err(why) => {
            out(&unanswered(env, why));
            let known = match why {
                Unanswered::NotRunning => "enrolled, offline",
                _ => "enrolled",
            };
            for slug in layout(env).enrolled().unwrap_or_default() {
                out(&format!("{slug}  {known}"));
            }
        }
    }
    let here = OnceLock::new();
    for slug in layout(env).enrolled().unwrap_or_default() {
        for line in servers(env, &slug, &here).await {
            out(&format!("{slug}  {line}"));
        }
    }
    exit::OK
}
