//! `buffmyagent stop-all [--pause] [--org <slug>]`: the kill switch at the machine (`105/14`).
//!
//! With the daemon running it sends `stop-all` on the local socket: the daemon's `kill`
//! capability stops every run, stdio server, query and request of each enrolment (or the one
//! named) and answers with counts per capability, survivors included. `--pause` also pauses the
//! enrolment until `buffmyagent resume`. With the daemon down nothing is running; `--pause`
//! still stores the pause, so the next start is paused.

use serde_json::Value;

use crate::cmd::common::{layout, out, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "stop-all",
        usage: &["buffmyagent stop-all [--pause] [--org <slug>]  stop every run, server and request now"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// The lines of the daemon's `stop-all` answer, and whether every enrolment is done.
#[must_use]
pub fn lines(answer: &Value) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut done = answer["ok"] == true;
    for row in answer["enrolments"].as_array().cloned().unwrap_or_default() {
        let org = row["org"].as_str().unwrap_or("?");
        let Some(kill) = row.get("answer") else {
            done = false;
            let code = row["code"].as_str().unwrap_or("?");
            lines.push(format!("{org}  not stopped ({code})"));
            continue;
        };
        let ok = kill["done"] == true;
        done &= ok;
        lines.push(format!(
            "{org}  stopped {}  survivors {}  {}{}",
            kill["stopped"].as_u64().unwrap_or(0),
            kill["survivors"].as_u64().unwrap_or(0),
            if ok { "done" } else { "NOT DONE" },
            if kill["timed_out"] == true {
                " (timed out)"
            } else {
                ""
            },
        ));
        for cap in kill["capabilities"].as_array().cloned().unwrap_or_default() {
            if cap["survivors"].as_u64().unwrap_or(0) > 0 {
                lines.push(format!(
                    "{org}  {} still has {} running",
                    cap["name"].as_str().unwrap_or("?"),
                    cap["survivors"]
                ));
            }
        }
        if let Some(pause) = kill["paused"].as_str() {
            lines.push(format!(
                "{org}  paused ({pause}): `buffmyagent resume` clears it"
            ));
        }
    }
    (lines, done)
}

/// Runs `stop-all`. Exit 1 when anything survived or an enrolment did not answer.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = crate::cmd::common::org_flag(args);
    let pause = rest.contains(&"--pause");
    if rest.iter().any(|word| *word != "--pause") || (args.contains(&"--org") && org.is_none()) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let enrolled = layout(env).enrolled().unwrap_or_default();
    if let Some(org) = org
        && !enrolled.iter().any(|slug| slug == org)
    {
        return refused("no such enrolment", bma_types::Code::HelperEnrolmentInvalid);
    }
    let mut cmd = String::from("stop-all");
    if pause {
        cmd.push_str(" --pause");
    }
    if let Some(org) = org {
        cmd.push(' ');
        cmd.push_str(org);
    }
    match bma_daemon::ipc::ask_control(&env.daemon_socket, &cmd).await {
        Ok(answer) => {
            let (lines, done) = lines(&answer);
            for line in lines {
                out(&line);
            }
            if done { exit::OK } else { exit::REFUSED }
        }
        Err(bma_daemon::ipc::Unanswered::Unconfirmed) => refused(
            "the helper daemon took the request and did not answer: not confirmed",
            bma_types::Code::HelperOffline,
        ),
        Err(bma_daemon::ipc::Unanswered::NotRunning) => {
            out("the helper daemon is not running: nothing is running to stop");
            if !pause {
                return exit::OK;
            }
            let id = format!("local-{}", bma_daemon::hello::now_ms());
            for slug in enrolled
                .iter()
                .filter(|slug| org.is_none_or(|org| org == *slug))
            {
                let Some(dirs) = layout(env).dirs(slug) else {
                    continue;
                };
                if bma_daemon::state::pause::write(&dirs.state, Some(&id)).is_err() {
                    return refused("the pause could not be stored", bma_types::Code::HelperBusy);
                }
                out(&format!(
                    "{slug}  paused ({id}): `buffmyagent resume` clears it"
                ));
            }
            exit::OK
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_survivor_is_never_reported_done() {
        let answer = json!({ "ok": true, "enrolments": [
            { "org": "acme", "answer": { "done": false, "stopped": 3, "survivors": 1,
              "capabilities": [{ "name": "bma-mcphost", "stopped": 2, "survivors": 1 }] } },
            { "org": "bravo", "answer": { "done": true, "stopped": 0, "survivors": 0, "paused": "local-1" } },
        ]});
        let (lines, done) = lines(&answer);
        assert!(!done);
        assert_eq!(lines[0], "acme  stopped 3  survivors 1  NOT DONE");
        assert_eq!(lines[1], "acme  bma-mcphost still has 1 running");
        assert_eq!(
            lines[3],
            "bravo  paused (local-1): `buffmyagent resume` clears it"
        );
        let refused = json!({ "ok": true, "enrolments": [{ "org": "acme", "code": "X_HELPER_UNSUPPORTED" }] });
        assert!(!super::lines(&refused).1);
    }
}
