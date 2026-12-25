//! What a started server may reach (`105/12`): the facts of one start for [`bma_sandbox`], and
//! whether it starts at all.
//!
//! Every server that runs as a program of this machine starts under the rules, whether or not
//! anybody asked for a sandbox. A `docker` server does not: it runs in a container that is given
//! no folder of the person's, and the `docker` command needs the socket the rules close.
//!
//! | This machine | A server |
//! |---|---|
//! | holds all of it | starts |
//! | leaves something open ([`Open`]) | starts once the person agreed to that, here |
//! | holds nothing ([`bma_sandbox::Why`]) | starts, unprotected, once the person said so, here |
//!
//! Else it is `X_HELPER_SANDBOX_UNAVAILABLE`, and nothing was started. `buffmyagent stdio reach`
//! shows all of it, and is the one place to agree or to make an exception.

use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_proc::{Forbidden, Sandbox, Workspaces};
use bma_sandbox::{Exception, Open, Reach, Why};
use bma_types::{Code, ConnectionId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::local::Local;
use crate::pin::Runner;
use crate::runners::Launch;

/// The cause of a refusal while the person has not agreed to what this machine leaves open.
pub const NOT_AGREED: &str = "not_agreed";
/// The cause of a server that ended before it answered, under the rules.
pub const ENDED_EARLY: &str = "server_exited_under_rules";

/// One exception, as `stdio.json` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    /// The one connection it is for.
    pub connection: ConnectionId,
    /// What it opens.
    pub what: Exception,
}

impl Local {
    /// What the person opened for `connection`'s server.
    #[must_use]
    pub fn exceptions(&self, connection: ConnectionId) -> Vec<Exception> {
        let own = self.file.reach.iter();
        own.filter(|allowed| allowed.connection == connection)
            .map(|allowed| allowed.what.clone())
            .collect()
    }

    /// Another one whenever the person changed what `connection`'s server may reach.
    pub(crate) fn allowed_mark(&self, connection: ConnectionId) -> [u8; 32] {
        let said = (self.exceptions(connection), self.file.unprotected);
        Sha256::digest(serde_json::to_vec(&said).unwrap_or_default()).into()
    }

    /// Every exception.
    #[must_use]
    pub fn reach(&self) -> &[Allowed] {
        &self.file.reach
    }

    /// What this machine leaves open and the person agreed to.
    #[must_use]
    pub fn agreed(&self) -> &[Open] {
        &self.file.agreed
    }

    /// Servers may run where nothing keeps them from the person's keys.
    #[must_use]
    pub fn unprotected(&self) -> bool {
        self.file.unprotected
    }
}

/// The folders of one start.
pub(crate) struct Place<'a> {
    pub(crate) runner: Runner,
    pub(crate) launch: &'a Launch,
    /// The server's installed files.
    pub(crate) install: &'a Path,
    pub(crate) cwd: &'a Path,
    pub(crate) home: &'a Path,
}

fn unavailable(cause: &'static str) -> Refusal {
    Refusal::from(Code::HelperSandboxUnavailable).with_cause(cause)
}

/// The workspaces of every enrolment beside the one at `enrolment`: each belongs to a job of its
/// own.
fn workspaces(enrolment: &Path) -> Result<Vec<PathBuf>, Refusal> {
    let entries = enrolment
        .parent()
        .and_then(|all| std::fs::read_dir(all).ok())
        .ok_or_else(|| unavailable("workspaces"))?;
    let mut bound = Vec::new();
    for entry in entries {
        let dir = entry.map_err(|_| unavailable("workspaces"))?.path();
        if dir.join(bma_proc::workspace::FILE).exists() {
            let list = Workspaces::open(&dir, Forbidden::new(None, &dir, &dir)).list();
            let list = list.map_err(|_| unavailable("workspaces"))?;
            bound.extend(list.into_iter().map(|binding| binding.path));
        }
    }
    Ok(bound)
}

fn facts(
    config: &Config,
    enrolment: &Path,
    exceptions: Vec<Exception>,
    place: &Place<'_>,
) -> Result<Reach, Refusal> {
    let person = config.person.clone().ok_or_else(|| unavailable("place"))?;
    let mut closed = person.helper;
    closed.extend(workspaces(enrolment)?);
    // What it runs, and nothing beside it: a `binary` lies in a folder with other programs.
    let mut program = vec![place.launch.program.path().to_path_buf()];
    if place.runner != Runner::Binary {
        program.push(place.install.to_path_buf());
    }
    Ok(Reach {
        home: person.home,
        runtime: person.runtime,
        own: vec![place.cwd.to_path_buf(), place.home.to_path_buf()],
        program,
        closed,
        keys: person.keys,
        path: config.runner_dirs.clone(),
        exceptions,
    })
}

/// Whether the person agreed to what this machine leaves open. Asked before a start is tried, so it
/// answers as itself each time and is no failed start.
///
/// # Errors
///
/// `X_HELPER_SANDBOX_UNAVAILABLE`: with [`NOT_AGREED`], or with why nothing holds here.
pub(crate) fn agreed(local: &Local, runner: Runner) -> Result<(), Refusal> {
    if runner == Runner::Docker {
        return Ok(());
    }
    let cause = not_agreed(&bma_sandbox::here(), local);
    cause.map_or(Ok(()), |cause| {
        tracing::warn!(
            cause,
            "a server did not start: see `buffmyagent stdio reach`"
        );
        Err(unavailable(cause))
    })
}

fn not_agreed(here: &Result<Vec<Open>, Why>, local: &Local) -> Option<&'static str> {
    match here {
        Ok(open) if open.iter().all(|each| local.agreed().contains(each)) => None,
        Ok(_) => Some(NOT_AGREED),
        Err(_) if local.unprotected() => None,
        Err(why) => Some(why.cause()),
    }
}

/// What a server of `connection` starts under, once the person [`agreed`]. What an allowed socket
/// costs beyond that was part of the question for that socket.
///
/// # Errors
///
/// `X_HELPER_SANDBOX_UNAVAILABLE`, with why the rules cannot hold for this server.
pub(crate) async fn sandbox(
    config: &Config,
    local: &Local,
    enrolment: &Path,
    connection: ConnectionId,
    place: &Place<'_>,
) -> Result<Sandbox, Refusal> {
    if place.runner == Runner::Docker {
        return Ok(Sandbox::Off);
    }
    let reach = facts(config, enrolment, local.exceptions(connection), place)?;
    let asked = reach.clone();
    let holds = tokio::task::spawn_blocking(move || bma_sandbox::check(&asked))
        .await
        .map_err(|_| unavailable("check"))?;
    match holds {
        Ok(_) => Ok(Sandbox::Keys(Box::new(reach))),
        Err(why) if local.unprotected() => {
            tracing::warn!(cause = why.cause(), "a server starts unprotected");
            Ok(Sandbox::Off)
        }
        Err(why) => {
            tracing::warn!(
                cause = why.cause(),
                "a server did not start: see `buffmyagent stdio reach`"
            );
            Err(unavailable(why.cause()))
        }
    }
}

/// A server that ended before it answered may have missed something the rules close. The refusal
/// says so in its cause; which file it was is not known, and what the server printed is no proof.
pub(crate) fn ended(refusal: Refusal, sandbox: &Sandbox) -> Refusal {
    if *sandbox == Sandbox::Off || refusal.cause.as_deref() != Some("server_exited") {
        return refusal;
    }
    tracing::warn!(
        "a server ended early. Closed to it: hidden places of the home, saved keys and sign-ins, \
         the helper's own files, Unix sockets. `buffmyagent stdio reach` shows and grants an \
         exception"
    );
    Refusal::from(refusal.code).with_cause(ENDED_EARLY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_needs_the_agreement_to_exactly_what_stays_open() {
        let said = |agreed: &[Open], unprotected| {
            let mut local = Local::default();
            local.file.agreed = agreed.to_vec();
            local.file.unprotected = unprotected;
            local
        };
        let partly = Ok(vec![Open::Signals]);
        for (here, local, cause) in [
            (Ok(Vec::new()), said(&[], false), None),
            (partly.clone(), said(&[], false), Some(NOT_AGREED)),
            (partly.clone(), said(&[Open::Signals], false), None),
            // That servers may run where nothing holds says nothing about a kernel that holds.
            (partly, said(&[], true), Some(NOT_AGREED)),
            (
                Err(Why::Kernel),
                said(&[Open::Signals], false),
                Some("kernel"),
            ),
            (Err(Why::Kernel), said(&[], true), None),
        ] {
            assert_eq!(not_agreed(&here, &local), cause, "{here:?}");
        }
    }
}
