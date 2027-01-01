//! `buffmyagent doctor`: one line and one fix per check.
//!
//! | Check | From |
//! |---|---|
//! | keystore kind | the config directory (`keys.bin` means no OS keystore) |
//! | daemon | its socket |
//! | each enrolment: files and MACs, tunnel, last token error, clock skew, local marks, capabilities | the daemon's `doctor` answer, or the files when it is down (not when it runs and could not be asked: it holds them) |
//! | each enrolment: pause, sandbox mode, runners, adapters, runtimes, databases, disk used by logs and handles (`105/14`) | `bma_control::doctor` |
//! | version, channel, updates | `bma_update` |

use bma_daemon::ipc::Unanswered;
use serde_json::Value;

use crate::cmd::common::{ask_daemon, layout, out, trust, unanswered};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "doctor",
        usage: &["buffmyagent doctor               check this machine's helper, one fix per problem"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Clock skew past this is a problem: approvals and tokens carry times.
const SKEW_MS: i64 = 60_000;

fn line(ok: bool, what: &str, fix: &str) -> String {
    if ok {
        format!("ok    {what}")
    } else {
        format!("fix   {what}: {fix}")
    }
}

/// The lines of a daemon's `doctor` answer, one enrolment after another.
#[must_use]
pub fn enrolment_lines(row: &Value) -> Vec<String> {
    let org = row["org"].as_str().unwrap_or("?");
    let tunnel = row["tunnel"].as_str().unwrap_or("none");
    let skew = row["skew_ms"].as_i64().unwrap_or(0);
    let mut lines = vec![
        line(
            row["pins"] == "ok",
            &format!("{org} pins.json"),
            "run `buffmyagent approvers repair`",
        ),
        line(
            row["gates"] == "ok",
            &format!("{org} gates.json"),
            "run `buffmyagent gates set <file>`",
        ),
        line(
            tunnel == "online",
            &format!("{org} tunnel {tunnel}"),
            "check the network; `auth_failed` means this helper was revoked: enroll again",
        ),
        line(
            skew.abs() <= SKEW_MS,
            &format!("{org} clock skew {skew} ms"),
            "set this machine's clock from the network",
        ),
        line(
            row["local_marks"] != "unreadable",
            &format!(
                "{org} local.json {}",
                row["local_marks"].as_str().unwrap_or("?")
            ),
            "fix or remove local.json: nothing is marked local until then",
        ),
    ];
    if let Some(code) = row["token_error"].as_str() {
        lines.push(line(
            false,
            &format!("{org} token ({code})"),
            "check that this helper is not revoked",
        ));
    }
    let names: Vec<&str> = row["capabilities"]
        .as_array()
        .map(|all| all.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    lines.push(line(
        true,
        &format!("{org} capabilities: {}", names.join(", ")),
        "",
    ));
    lines
}

/// Every line doctor prints, in order. `report` puts the same lines in its archive.
pub async fn lines(env: &Env) -> Vec<String> {
    let mut lines = Vec::new();
    let file_keys = env
        .config_dir
        .join(bma_daemon::keystore::KEYS_FILE)
        .exists();
    lines.push(line(
        !file_keys,
        if file_keys {
            "keystore: keys.bin (no OS keystore)"
        } else {
            "keystore: the OS keystore"
        },
        "keys are in a 0600 file; install and start a Secret Service, then enroll again",
    ));
    match ask_daemon(env, "doctor").await {
        Ok(answer) => {
            lines.push(line(
                answer["core_limit"] == 0,
                "daemon running, core dumps off",
                "restart the daemon",
            ));
            for row in answer["enrolments"].as_array().cloned().unwrap_or_default() {
                lines.extend(enrolment_lines(&row));
                let org = row["org"].as_str().unwrap_or("?");
                let checks = bma_control::doctor::checks(&env.state_dir, org, Some(&row));
                lines.extend(checks.iter().map(bma_control::doctor::Check::line));
            }
            for row in answer["failed"].as_array().cloned().unwrap_or_default() {
                let org = row["org"].as_str().unwrap_or("?");
                let code = row["code"].as_str().unwrap_or("?");
                lines.push(line(
                    false,
                    &format!("{org} not open ({code})"),
                    "run `buffmyagent unenroll` and enroll again",
                ));
            }
        }
        Err(why) if why != Unanswered::NotRunning => {
            lines.push(line(false, "daemon not asked", &unanswered(env, why)))
        }
        Err(_) => {
            lines.push(line(
                false,
                "daemon not running",
                "start it with `buffmyagent service start`, or by hand with `buffmyagent run`",
            ));
            for slug in layout(env).enrolled().unwrap_or_default() {
                let opened = trust(env, &slug).await;
                let fine = opened.as_ref().is_ok_and(|(trust, _)| {
                    let gate = trust.gate();
                    gate.pins().is_some() && gate.gates().is_some()
                });
                lines.push(line(
                    fine,
                    &format!("{slug} files and MACs"),
                    "run `buffmyagent approvers repair`, or unenroll and enroll again",
                ));
                let checks = bma_control::doctor::checks(&env.state_dir, &slug, None);
                lines.extend(checks.iter().map(bma_control::doctor::Check::line));
            }
        }
    }
    if let Some(updater) = bma_update::configured() {
        let found = updater.doctor();
        lines.extend(found.iter().map(|(ok, what, fix)| line(*ok, what, fix)));
    }
    lines
}

/// Runs `doctor`. Exit 1 when any line says `fix`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    if !args.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let lines = lines(env).await;
    let failing = lines.iter().any(|line| line.starts_with("fix"));
    for line in lines {
        out(&line);
    }
    if failing { exit::REFUSED } else { exit::OK }
}
