//! `buffmyagent logs [--follow] [--org <slug>]`: this machine's log of one enrolment (`105/14`).
//!
//! Prints the last 200 lines of its newest file (`<state>/<slug>/logs/helper.log`). With
//! `--follow` it then prints each new line as the daemon writes it: on Linux it waits on inotify,
//! with no polling, across rotations; elsewhere it says follow is not built and stops after the
//! tail. The lines are the redacted JSON the daemon wrote: ids, codes, hosts, counts, durations.

use bma_control::log_file::{FILE, logs_dir};
use bma_control::log_read::{follow, tail};

use crate::cmd::common::{org_flag, out, pick_org, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "logs",
        usage: &["buffmyagent logs [--follow] [--org <slug>]  print this machine's log of an enrolment"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Lines printed before following.
const TAIL_LINES: usize = 200;

/// Runs `logs`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    let follows = rest.contains(&"--follow");
    if rest.iter().any(|word| *word != "--follow") || (args.contains(&"--org") && org.is_none()) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let slug = match pick_org(env, org) {
        Ok(slug) => slug,
        Err(code) => return refused("name the enrolment with --org <slug>", code),
    };
    let dir = logs_dir(&env.state_dir, Some(&slug));
    let offset = match tail(&dir.join(FILE), TAIL_LINES) {
        Ok((lines, end)) => {
            for line in lines {
                out(&line);
            }
            end
        }
        Err(_) => {
            out(&format!("{slug}: no log yet"));
            0
        }
    };
    if !follows {
        return exit::OK;
    }
    let followed = tokio::task::spawn_blocking(move || {
        follow(&dir, offset, &mut |line| {
            out(line);
            true
        })
    })
    .await;
    match followed {
        Ok(Ok(())) => exit::OK,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::Unsupported => {
            out(
                "--follow is not built on this system: run `buffmyagent logs` again for newer lines",
            );
            exit::OK
        }
        _ => refused(
            "the log could not be followed",
            bma_types::Code::HelperUnsupported,
        ),
    }
}
