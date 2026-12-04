//! `buffmyagent resume [--org <slug>]`: clears a pause at the machine (`105/14`).
//!
//! A kill may pause an enrolment: it then answers only `ping`, `kill`, `resume`, `update.check`
//! and `handle.*`. A `resume` from the cloud changes nothing until signed resume statements land
//! (`108/08`); this command, run by the person at the machine, clears it. With the daemon running
//! it asks the daemon (which tells the cloud at once); with it down it removes the stored pause.

use crate::cmd::common::{layout, org_flag, out, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "resume",
        usage: &["buffmyagent resume [--org <slug>]  clear the pause a kill set on this machine"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `resume`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    if !rest.is_empty() || (args.contains(&"--org") && org.is_none()) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let enrolled = layout(env).enrolled().unwrap_or_default();
    if let Some(org) = org
        && !enrolled.iter().any(|slug| slug == org)
    {
        return refused("no such enrolment", bma_types::Code::HelperEnrolmentInvalid);
    }
    let cmd = org.map_or_else(|| "resume".to_owned(), |org| format!("resume {org}"));
    match bma_daemon::ipc::ask_control(&env.daemon_socket, &cmd).await {
        Ok(answer) if answer["ok"] == true => {
            let resumed = answer["resumed"].as_array().cloned().unwrap_or_default();
            if resumed.is_empty() {
                out("nothing was paused");
            }
            for slug in resumed {
                out(&format!("{}  resumed", slug.as_str().unwrap_or("?")));
            }
            exit::OK
        }
        Ok(answer) => {
            let code = answer["code"].as_str().and_then(|code| code.parse().ok());
            refused("not resumed", code.unwrap_or(bma_types::Code::HelperBusy))
        }
        Err(bma_daemon::ipc::Unanswered::Unconfirmed) => refused(
            "the helper daemon took the request and did not answer: not confirmed",
            bma_types::Code::HelperOffline,
        ),
        Err(bma_daemon::ipc::Unanswered::NotRunning) => {
            let mut any = false;
            for slug in enrolled
                .iter()
                .filter(|slug| org.is_none_or(|org| org == *slug))
            {
                let Some(dirs) = layout(env).dirs(slug) else {
                    continue;
                };
                if bma_daemon::state::pause::read(&dirs.state).is_none() {
                    continue;
                }
                if bma_daemon::state::pause::write(&dirs.state, None).is_err() {
                    return refused(
                        "the pause could not be cleared",
                        bma_types::Code::HelperBusy,
                    );
                }
                any = true;
                out(&format!("{slug}  resumed"));
            }
            if !any {
                out("nothing was paused");
            }
            exit::OK
        }
    }
}
