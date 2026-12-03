//! `buffmyagent local add|list|remove <connection|host>` and `local tls off|on <connection>`:
//! what a person marks as on their own network, at this machine (`105/18`, `bma_egress::local`).
//! The cloud has no message that writes `local.json`; this command is the only writer. The
//! daemon reads the file on every call, so it may run or not.

use std::path::PathBuf;
use std::str::FromStr;

use bma_egress::{LocalMarks, Mark, WriteError};
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{layout, org_flag, out, pick_org, refused};
use crate::cmd::printable::say;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "local",
        usage: &[
            "buffmyagent local add <connection|host>     mark a connection or exact host as on your own network",
            "buffmyagent local remove <connection|host>  remove that mark",
            "buffmyagent local list                      print the marks",
            "buffmyagent local tls off|on <connection>   no TLS on my network, for a marked connection",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// The enrolment directory `--org` names, or the only one.
pub(crate) fn enrolment_dir(env: &Env, org: Option<&str>) -> Result<PathBuf, i32> {
    let slug =
        pick_org(env, org).map_err(|code| refused("name the enrolment with --org <slug>", code))?;
    layout(env)
        .dirs(&slug)
        .map(|dirs| dirs.enrolment)
        .ok_or_else(|| {
            refused(
                "the enrolment has no directory",
                Code::HelperEnrolmentInvalid,
            )
        })
}

/// The exit status of a refused write.
pub(crate) fn write_refused(file: &str, error: &WriteError) -> i32 {
    match error {
        WriteError::Invalid => {
            say(&format!("buffmyagent: {error}"));
            exit::USAGE
        }
        WriteError::Unreadable => refused(
            &format!("{file} could not be read: fix or remove it first"),
            Code::HelperEnrolmentInvalid,
        ),
        WriteError::Io(_) => refused(
            &format!("{file} could not be written"),
            Code::HelperPathRefused,
        ),
    }
}

/// Runs `local`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    if !matches!(
        rest.as_slice(),
        ["add" | "remove", _] | ["list"] | ["tls", "on" | "off", _]
    ) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let dir = match enrolment_dir(env, org) {
        Ok(dir) => dir,
        Err(status) => return status,
    };
    let done = match rest.as_slice() {
        ["list"] => return list(&LocalMarks::load(&dir)),
        ["add", word] => Mark::from_str(word).and_then(|mark| bma_egress::local::add(&dir, &mark)),
        ["remove", word] => {
            Mark::from_str(word).and_then(|mark| bma_egress::local::remove(&dir, &mark))
        }
        ["tls", word, connection] => match ConnectionId::from_str(connection) {
            // `tls off` is the tick: no TLS on my network.
            Ok(id) => bma_egress::local::set_no_tls(&dir, id, *word == "off"),
            Err(_) => Err(WriteError::Invalid),
        },
        _ => return exit::USAGE,
    };
    match done {
        Ok(true) => {
            out("done");
            exit::OK
        }
        Ok(false) => {
            out("unchanged");
            exit::OK
        }
        Err(error) => write_refused(bma_egress::LOCAL_FILE, &error),
    }
}

fn list(marks: &LocalMarks) -> i32 {
    if marks.loaded() == bma_egress::Loaded::Unreadable {
        return refused(
            "local.json could not be read: nothing is marked until it is fixed",
            Code::HelperEnrolmentInvalid,
        );
    }
    let (connections, hosts, no_tls) = marks.entries();
    for id in connections {
        let tls = if no_tls.contains(&id) {
            "  (no TLS on my network)"
        } else {
            ""
        };
        out(&format!("connection {id}{tls}"));
    }
    for host in hosts {
        out(&format!("host {host}"));
    }
    exit::OK
}
