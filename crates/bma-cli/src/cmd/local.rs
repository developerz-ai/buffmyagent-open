//! `buffmyagent local add|remove <connection> [--host <host>]...`, `local list` and
//! `local tls off|on <connection>`: what a person marks as on their own network, at this machine
//! (`105/18`, `bma_egress::local`). `add` asks the person at this machine first (`cmd::confirm`);
//! `remove` only narrows and does not. A mark names its exact hosts: a call of the connection may
//! reach a private or loopback address only when it dials one of them. The cloud has no message
//! that writes `local.json`; this command is the only writer. The file is sealed with the
//! enrolment's key and anchored in its ledger (`bma_egress::seal`), which the daemon holds while it
//! runs: stop it first, then start it again; it reads the file on every call.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use bma_egress::{LocalMarks, WriteError};
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{layout, org_flag, out, pick_org, refused, trust};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::cmd::printable::say;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "local",
        usage: &[
            "buffmyagent local add <connection> --host <host>...     mark a connection local, with the exact hosts it may reach",
            "buffmyagent local remove <connection> [--host <host>]...  remove those hosts, or the whole mark",
            "buffmyagent local list                                    print the marks",
            "buffmyagent local tls off|on <connection>                 no TLS on my network, for a marked connection",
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

/// The enrolment directory `--org` names, with its trust files opened and registered, so
/// `local.json` and `grants.json` are read and written sealed (`bma_egress::seal`). Keep the
/// returned value alive while they are used. The daemon holds the ledger: it must be stopped.
pub(crate) async fn sealed_enrolment(
    env: &Env,
    org: Option<&str>,
) -> Result<(PathBuf, Arc<dyn bma_egress::seal::Seal>), i32> {
    let dir = enrolment_dir(env, org)?;
    let slug =
        pick_org(env, org).map_err(|code| refused("name the enrolment with --org <slug>", code))?;
    match trust(env, &slug).await {
        Ok((trust, _)) => {
            let seal: Arc<dyn bma_egress::seal::Seal> = Arc::new(trust);
            bma_egress::seal::register(&dir, &seal);
            Ok((dir, seal))
        }
        Err(Code::HelperBusy) => Err(refused(
            "stop the daemon first: it holds the ledger the sealed files are anchored in",
            Code::HelperBusy,
        )),
        Err(code) => Err(refused("the enrolment's keys could not be opened", code)),
    }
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

/// The connection and the `--host` values of `add` and `remove`; `None` for anything else.
fn connection_and_hosts(words: &[&str]) -> Option<(ConnectionId, Vec<String>)> {
    let (first, rest) = words.split_first()?;
    let id = ConnectionId::from_str(first).ok()?;
    let mut hosts = Vec::new();
    let mut rest = rest.iter();
    while let Some(word) = rest.next() {
        match (*word, rest.next()) {
            ("--host", Some(host)) => hosts.push((*host).to_owned()),
            _ => return None,
        }
    }
    Some((id, hosts))
}

/// Adds the mark of `id` with `hosts` once a person at this machine confirmed what will be
/// written (`cmd::confirm`): a mark widens what the helper may reach. Nothing is written when
/// they did not.
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` when the write was not confirmed.
pub(crate) fn add_confirmed(
    dir: &Path,
    id: ConnectionId,
    hosts: &[String],
    confirm: &dyn Confirm,
) -> Result<Result<bool, WriteError>, Code> {
    let mut what = vec![format!(
        "{}: connection {id} marked local, on your own network",
        bma_egress::LOCAL_FILE
    )];
    what.extend(hosts.iter().map(|host| format!("it may reach {host}")));
    confirm.confirm(&what)?;
    Ok(bma_egress::local::add(dir, id, hosts))
}

/// Runs `local`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    let marked = match rest.as_slice() {
        ["add" | "remove", words @ ..] => match connection_and_hosts(words) {
            Some(found) => Some(found),
            None => {
                eprintln!("{}", usage());
                return exit::USAGE;
            }
        },
        ["list"] | ["tls", "on" | "off", _] => None,
        _ => {
            eprintln!("{}", usage());
            return exit::USAGE;
        }
    };
    let hosts = marked
        .as_ref()
        .map_or(&[][..], |(_, hosts)| hosts.as_slice());
    if hosts
        .iter()
        .any(|host| bma_egress::local::host(host).is_err())
    {
        say(
            "buffmyagent: --host takes an exact name or address with no port, path or pattern: \
             --host 127.0.0.1, --host nas.example.com, --host ::1",
        );
        return exit::USAGE;
    }
    let (dir, _seal) = match sealed_enrolment(env, org).await {
        Ok(found) => found,
        Err(status) => return status,
    };
    let done = match (rest.as_slice(), marked) {
        (["list"], _) => return list(&LocalMarks::load(&dir)),
        (["add", ..], Some((id, hosts))) => {
            let done = match add_confirmed(&dir, id, &hosts, &Terminal::of(env)) {
                Ok(done) => done,
                Err(code) => return refused("the mark was not confirmed at this machine", code),
            };
            if done.is_ok()
                && LocalMarks::load(&dir)
                    .entries()
                    .iter()
                    .any(|m| m.connection == id && m.hosts.is_empty())
            {
                out(
                    "no host is marked for it: it reaches no private address until you add one with --host",
                );
            }
            done
        }
        (["remove", ..], Some((id, hosts))) => bma_egress::local::remove(&dir, id, &hosts),
        (["tls", word, connection], _) => match ConnectionId::from_str(connection) {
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
    for mark in marks.entries() {
        let tls = if mark.no_tls {
            "  (no TLS on my network)"
        } else {
            ""
        };
        let hosts = if mark.hosts.is_empty() {
            "no host: reaches no private address".to_owned()
        } else {
            format!("hosts {}", mark.hosts.join(", "))
        };
        out(&format!("connection {}  {hosts}{tls}", mark.connection));
    }
    exit::OK
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const A: &str = "0192f0c0-3333-7000-8000-000000000001";

    struct Answer(bool);

    impl Confirm for Answer {
        fn confirm(&self, what: &[String]) -> Result<(), Code> {
            assert!(what.iter().any(|line| line.contains("nas.example.com")));
            if self.0 {
                Ok(())
            } else {
                Err(Code::HelperApprovalRefused)
            }
        }
    }

    #[test]
    fn a_mark_is_written_only_once_confirmed_at_the_machine() {
        let dir = tempfile::tempdir().unwrap();
        let key = bma_approval::sealed::MacKey::new([7; 32]);
        let _seal = bma_egress::seal::open_in(dir.path(), key).unwrap();
        let id = ConnectionId::from_str(A).unwrap();
        let hosts = ["nas.example.com".to_owned()];
        let refused = add_confirmed(dir.path(), id, &hosts, &Answer(false));
        assert_eq!(refused.unwrap_err(), Code::HelperApprovalRefused);
        assert!(!dir.path().join(bma_egress::LOCAL_FILE).exists());
        assert!(
            add_confirmed(dir.path(), id, &hosts, &Answer(true))
                .unwrap()
                .unwrap()
        );
        assert!(LocalMarks::load(dir.path()).is_marked_host(id, "nas.example.com"));
    }

    #[test]
    fn add_takes_a_connection_and_repeated_hosts_only() {
        let words = [A, "--host", "nas.example.com", "--host", "10.0.0.5"];
        let (id, hosts) = connection_and_hosts(&words).unwrap();
        assert_eq!(id.to_string(), A);
        assert_eq!(hosts, ["nas.example.com", "10.0.0.5"]);
        assert!(connection_and_hosts(&[A]).is_some_and(|(_, hosts)| hosts.is_empty()));
        for bad in [
            &["nas.example.com"][..],
            &[A, "--host"],
            &[A, "nas.example.com"],
            &[A, "--port", "1"],
            &[],
        ] {
            assert!(connection_and_hosts(bad).is_none(), "{bad:?}");
        }
    }
}
