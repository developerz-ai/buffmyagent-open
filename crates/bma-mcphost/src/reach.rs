//! What a started server may reach (`105/12`): the facts of one start for [`bma_sandbox`], and
//! whether it starts at all.
//!
//! Every server that runs as a program of this machine starts under the rules, whether or not
//! anybody asked for a sandbox. A `docker` server does not: it runs in a container that is given
//! no folder of the person's, and the `docker` command needs the socket the rules close. What a
//! package runs while it is installed starts under the same rules as its server.
//!
//! | This machine | A server |
//! |---|---|
//! | holds all of it | starts |
//! | leaves something open ([`Open`]) | starts once the person agreed to that, here |
//! | holds nothing ([`bma_sandbox::Why`]) | starts, unprotected, once the person said so, here |
//! | could hold it, and a place of the person's stands in the way, or it had no room | does not start |
//!
//! One that is to be kept to a [`Mode`] starts in it or not at all: that servers may run unprotected
//! was said of what every server is kept from, never of what was asked for on top.
//!
//! Else it is `X_HELPER_SANDBOX_UNAVAILABLE`, and nothing was started. `buffmyagent stdio reach`
//! shows all of it, and is the one place to agree or to make an exception.

use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_proc::{Forbidden, Program, Sandbox, Workspaces};
use bma_sandbox::{Mode, Open, Reach, Why};
use bma_types::{Code, ConnectionId};

use crate::config::Config;
use crate::local::{Local, LockRule};
use crate::mode::never;
use crate::pin::{Pin, Runner};

/// The cause of a refusal while the person has not agreed to what this machine leaves open.
pub const NOT_AGREED: &str = "not_agreed";
/// The cause of a server that ended before it answered, under the rules.
pub const ENDED_EARLY: &str = "server_exited_under_rules";
/// The cause of a refusal for a server that was stopped while it started: the person allows it less
/// than it was started with.
pub const CHANGED: &str = "settings_changed";

/// The folders of one start.
pub(crate) struct Place {
    /// What it runs, and nothing beside it: a `binary` lies in a folder with other programs.
    pub(crate) program: Vec<PathBuf>,
    /// What belongs to it alone.
    pub(crate) own: Vec<PathBuf>,
}

/// For whom something starts, and what it was admitted with: one answer for a server and for what its
/// package runs while it is installed.
pub(crate) struct Held<'a> {
    pub(crate) mode: Mode,
    /// What the full lock of its install must hash to.
    pub(crate) lock: LockRule,
    /// What the person allowed here when it was admitted.
    pub(crate) local: Local,
    pub(crate) config: &'a Config,
    pub(crate) enrolment: &'a Path,
    pub(crate) connection: ConnectionId,
}

/// Admits a start once more, by what holds when it is asked.
pub(crate) type Again<'a> = dyn Fn() -> Result<Held<'a>, Refusal> + Send + Sync + 'a;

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

/// Whether a server of `pin` can be kept to `mode`, and the person agreed to what this machine leaves
/// open. Asked before a start is tried, so it answers as itself each time and is no failed start.
///
/// # Errors
///
/// `X_HELPER_SANDBOX_UNAVAILABLE`: with [`NOT_AGREED`], with why nothing holds here, or with why this
/// server can be in no such mode ([`crate::mode`]).
pub(crate) fn agreed(local: &Local, pin: &Pin, mode: Mode) -> Result<(), Refusal> {
    let cause = never(pin.runner, pin.install_scripts, mode).or_else(|| match pin.runner {
        Runner::Docker => None,
        Runner::Npx | Runner::Uvx | Runner::Binary => not_agreed(&bma_sandbox::here(), local, mode),
    });
    cause.map_or(Ok(()), |cause| {
        tracing::warn!(
            cause,
            "a server did not start: see `buffmyagent stdio reach`"
        );
        Err(unavailable(cause))
    })
}

fn not_agreed(here: &Result<Vec<Open>, Why>, local: &Local, mode: Mode) -> Option<&'static str> {
    match here {
        Ok(open) if open.iter().all(|each| local.agreed().contains(each)) => None,
        Ok(_) => Some(NOT_AGREED),
        Err(why) if goes_without(why, local, mode) => None,
        Err(why) => Some(why.cause()),
    }
}

impl Held<'_> {
    fn facts(&self, place: Place) -> Result<Reach, Refusal> {
        let person = self.config.person.clone();
        let person = person.ok_or_else(|| unavailable("place"))?;
        let mut closed = person.helper;
        closed.extend(workspaces(self.enrolment)?);
        Ok(Reach {
            mode: self.mode,
            home: person.home,
            runtime: person.runtime,
            own: place.own,
            program: place.program,
            closed,
            keys: person.keys,
            path: self.config.runner_dirs.clone(),
            exceptions: self.local.exceptions(self.connection),
        })
    }

    /// What a program of this connection starts under, once the person [`agreed`]. What an allowed
    /// socket costs beyond that was part of the question for that socket.
    ///
    /// # Errors
    ///
    /// `X_HELPER_SANDBOX_UNAVAILABLE`, with why the rules cannot hold for it.
    pub(crate) async fn sandbox(&self, place: Place) -> Result<Sandbox, Refusal> {
        let reach = self.facts(place)?;
        let asked = reach.clone();
        let holds = tokio::task::spawn_blocking(move || bma_sandbox::check(&asked))
            .await
            .map_err(|_| unavailable("check"))?;
        holds.map_or_else(
            |why| unheld(&why, &self.local, self.mode),
            |_| Ok(Sandbox::Keys(Box::new(reach))),
        )
    }

    /// What the commands start under that run a package's code while it is installed in `folder`,
    /// with `tool`: its build and install scripts, and those of all it depends on.
    pub(crate) async fn scripts(&self, tool: &Program, folder: &Path) -> Result<Sandbox, Refusal> {
        let place = Place {
            program: vec![tool.path().to_path_buf()],
            own: vec![folder.to_path_buf()],
        };
        self.sandbox(place).await
    }
}

/// Whether a server starts without the rules: the person said so for a machine that holds none. That
/// says nothing of a key with a second name, or of a home that cannot be read: there the rules could
/// hold, and only that place stands in the way. Nor of a trial that failed, or of a mode that was
/// asked for.
fn goes_without(why: &Why, local: &Local, mode: Mode) -> bool {
    local.unprotected() && why.holds_nothing() && mode == Mode::None
}

/// Where the rules do not hold: nothing at all, or no start.
fn unheld(why: &Why, local: &Local, mode: Mode) -> Result<Sandbox, Refusal> {
    if goes_without(why, local, mode) {
        tracing::warn!(cause = why.cause(), "a server starts unprotected");
        return Ok(Sandbox::Off);
    }
    tracing::warn!(
        cause = why.cause(),
        "a server did not start: see `buffmyagent stdio reach`"
    );
    Err(unavailable(why.cause()))
}

/// Whether what started under `sandbox` for `connection` may do more than the person allows by now:
/// they chose a closer mode, or took an exception back.
pub(crate) fn exceeds(sandbox: &Sandbox, local: &Local, connection: ConnectionId) -> bool {
    let (mode, opened) = match sandbox {
        Sandbox::Off => (Mode::None, &[][..]),
        Sandbox::Keys(reach) => (reach.mode, &reach.exceptions[..]),
    };
    let still = local.exceptions(connection);
    local.mode(connection) > mode || opened.iter().any(|each| !still.contains(each))
}

/// Says on this machine that the rules of `sandbox` may be why something ended.
pub(crate) fn hint(what: &str, sandbox: &Sandbox) {
    let Sandbox::Keys(reach) = sandbox else {
        return;
    };
    let closed = match reach.mode {
        Mode::None => {
            "hidden places of the home, saved keys and sign-ins, the helper's own files, Unix sockets"
        }
        Mode::Fs => "every file but the system's, its programs' and its own, Unix sockets",
        Mode::FsNonet => {
            "every file but the system's, its programs' and its own, Unix sockets, the network"
        }
    };
    tracing::warn!(
        "{what} ended early. Closed to it: {closed}. `buffmyagent stdio reach` shows and grants an \
         exception"
    );
}

/// A server that ended before it answered may have missed something the rules close. The refusal
/// says so in its cause; which file it was is not known, and what the server printed is no proof.
pub(crate) fn ended(refusal: Refusal, sandbox: &Sandbox) -> Refusal {
    if *sandbox == Sandbox::Off || refusal.cause.as_deref() != Some("server_exited") {
        return refusal;
    }
    hint("a server", sandbox);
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
            (Err(Why::Failed), said(&[], true), Some("failed")),
        ] {
            assert_eq!(not_agreed(&here, &local, Mode::None), cause, "{here:?}");
        }
    }

    #[test]
    fn a_server_without_rules_exceeds_every_mode_that_is_chosen() {
        let connection = "0192f0c0-3333-7000-8000-000000000003".parse().unwrap();
        let mut local = Local::default();
        assert!(!exceeds(&Sandbox::Off, &local, connection));
        for mode in [Mode::Fs, Mode::FsNonet] {
            local.file.modes = vec![crate::mode::Chosen { connection, mode }];
            assert!(exceeds(&Sandbox::Off, &local, connection), "{mode:?}");
        }
    }

    #[test]
    fn unprotected_was_said_of_a_machine_and_not_of_a_place_in_the_way() {
        let mut local = Local::default();
        local.file.unprotected = true;
        for (why, starts) in [
            (Why::System, true),
            (Why::Kernel, true),
            (Why::Filter, true),
            (Why::Failed, false),
            (Why::Place, false),
            (Why::SecondName("/home/ana/.ssh/id".into()), false),
        ] {
            assert_eq!(unheld(&why, &local, Mode::None).is_ok(), starts, "{why:?}");
            // And never of what was asked for on top.
            for mode in [Mode::Fs, Mode::FsNonet] {
                assert!(unheld(&why, &local, mode).is_err(), "{why:?} {mode:?}");
                let cause = not_agreed(&Err(why.clone()), &local, mode);
                assert_eq!(cause, Some(why.cause()), "{mode:?}");
            }
        }
        local.file.unprotected = false;
        assert!(unheld(&Why::Kernel, &local, Mode::None).is_err());
    }
}
