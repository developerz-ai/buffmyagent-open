//! The trampoline: the first process of every run, the helper binary itself under a hidden
//! command, and the run's parent for its whole life. `unsafe` is forbidden in this workspace, so
//! there is no `pre_exec` hook: the setup is done here, in a process of its own.
//!
//! ```text
//! <helper> __bma-run-trampoline --helper <pid> --cwd <dir> --sandbox <off or a reach> -- <program> [args...]
//! ```
//!
//! 1. `setsid()`: the run leads a new session (the run-handle gate of slice 08 requires it).
//!    Linux: then not dumpable, so the program cannot trace its trampoline. What it was started with
//!    beside the standard streams closes when the program starts: the run gets nothing else that
//!    the helper has open.
//! 2. Linux: become a child subreaper: every descendant that loses its parent, an escapee that
//!    calls `setsid()` included, is re-parented here, so every process of the run stays a
//!    descendant of this run's trampoline and of no other.
//! 3. `chdir(<dir>)`, then `getcwd()` must equal `<dir>`: a directory swapped for a link
//!    between the daemon's check and here is refused.
//! 4. Linux: watch the helper `<pid>`, its parent, and end the run when that is gone
//!    ([`crate::helper_gone`]).
//! 5. Spawn the program as its child, with the environment and the standard streams it was
//!    given. With rules in the run's [`Sandbox`] the child enters them first ([`crate::held`]);
//!    where they cannot hold, no program is started: [`NOT_HELD`]. On Linux the program leads its
//!    own process group, so its `kill 0` never reaches the trampoline. The trampoline then names itself `bmaP<pid>` and swaps its own standard
//!    streams for `/dev/null`: the run's pipes end once the program and its descendants are gone.
//! 6. Reap every child, the program and whatever it adopts, until none is left. When the program
//!    ends the name becomes `bmaX<code>` or `bmaS<signal>`: the daemon reads the program's real
//!    end from it ([`crate::supervise::program_end`]), since no other process can change it. The trampoline exits
//!    last, with the program's status (an exit code, or 128 plus the signal).
//!
//! The stop ladder never sends the trampoline `SIGINT` or `SIGTERM` (it holds no handlers, and
//! `std` cannot set any without `unsafe`): it signals the other members, and the trampoline
//! exits by itself once they are gone; only a last `SIGKILL` reaches it, after the others.
//!
//! Returns the exit status: [`REFUSED`] for a refused step, [`NOT_HELD`] when its rules cannot hold
//! here, [`EXEC_FAILED`] when the program could not be started, else the program's. Nothing it was
//! given is printed.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use bma_sandbox::{Reach, Why};

/// The hidden command the helper binary routes to [`run`].
pub const COMMAND: &str = "__bma-run-trampoline";
/// Exit status: a step before `exec` was refused (session, directory, sandbox, arguments).
pub const REFUSED: i32 = 121;
/// Exit status: the rules the run was to start under cannot hold here. The program was not started.
pub const NOT_HELD: i32 = 122;
/// Exit status: the program could not be started.
pub const EXEC_FAILED: i32 = 127;

/// What a run starts under, applied after `chdir` and before the program is started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Sandbox {
    /// Nothing: a program this machine's person or the helper chose, not a stranger's.
    #[default]
    Off,
    /// The person's keys are out of reach, and in a mode ([`bma_sandbox::Mode`]) all but the system
    /// and its own folders. Everything else stays as it is.
    Keys(Box<Reach>),
}

impl Sandbox {
    fn to_arg(&self) -> Result<OsString, Why> {
        match self {
            Sandbox::Off => Ok("off".into()),
            Sandbox::Keys(reach) => reach.to_arg().map(OsString::from),
        }
    }

    fn parse(arg: &OsStr) -> Option<Self> {
        if arg == "off" {
            return Some(Sandbox::Off);
        }
        Reach::from_arg(arg).map(|reach| Sandbox::Keys(Box::new(reach)))
    }
}

/// The trampoline's argument list for one run, after the executable itself.
///
/// # Errors
///
/// [`Why::Place`] for rules with a path that is no text.
pub(crate) fn args(
    cwd: &Path,
    sandbox: &Sandbox,
    program: &Path,
    rest: &[OsString],
) -> Result<Vec<OsString>, Why> {
    let mut out: Vec<OsString> = vec![
        COMMAND.into(),
        "--helper".into(),
        std::process::id().to_string().into(),
        "--cwd".into(),
        cwd.into(),
        "--sandbox".into(),
        sandbox.to_arg()?,
        "--".into(),
        program.into(),
    ];
    out.extend(rest.iter().cloned());
    Ok(out)
}

/// Runs the trampoline over `args` (everything after the executable's own name): returns once
/// the program and everything it started are gone.
#[must_use]
pub fn run(args: &[OsString]) -> i32 {
    if let Some(run) = parse(args) {
        return start(&run);
    }
    #[cfg(unix)]
    if let Some(held) = crate::held::parse(args) {
        return crate::held::start(&held);
    }
    refuse("the arguments are not a trampoline's")
}

/// One run, as its arguments tell it.
#[derive(Debug, PartialEq, Eq)]
struct Run<'a> {
    helper: i32,
    cwd: &'a Path,
    sandbox: Sandbox,
    program: &'a Path,
    rest: &'a [OsString],
}

fn parse(args: &[OsString]) -> Option<Run<'_>> {
    match args {
        [
            command,
            helper_flag,
            helper,
            cwd_flag,
            cwd,
            sandbox_flag,
            sandbox,
            dashes,
            program,
            rest @ ..,
        ] if command == COMMAND
            && helper_flag == "--helper"
            && cwd_flag == "--cwd"
            && sandbox_flag == "--sandbox"
            && dashes == "--" =>
        {
            let (cwd, program) = (Path::new(cwd), Path::new(program));
            (cwd.is_absolute() && program.is_absolute()).then_some(Run {
                helper: helper.to_str()?.parse().ok()?,
                cwd,
                sandbox: Sandbox::parse(sandbox)?,
                program,
                rest,
            })
        }
        _ => None,
    }
}

fn refuse(why: &str) -> i32 {
    eprintln!("buffmyagent: the run was not started: {why} (X_HELPER_PATH_REFUSED)");
    REFUSED
}

/// Says that the program could not be started, and answers the status of such a run.
#[cfg(unix)]
pub(crate) fn not_started(error: &std::io::Error) -> i32 {
    eprintln!(
        "buffmyagent: the run's program could not be started ({:?})",
        error.kind()
    );
    EXEC_FAILED
}

#[cfg(unix)]
fn start(run: &Run<'_>) -> i32 {
    use std::os::unix::ffi::OsStrExt;

    if rustix::process::setsid().is_err() {
        return refuse("a new session could not be made");
    }
    // The helper kept its own descriptors to itself. One that a thread of it opened in that moment may
    // have come along all the same, since not every system marks it in the same step: the program does
    // not get that either.
    close_fds::set_fds_cloexec(3, &[]);
    // Not dumpable: no other process of the user can trace it, read its memory or make it
    // rename itself or exit. The program, started by `exec`, is dumpable again.
    #[cfg(target_os = "linux")]
    if rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .is_err()
    {
        return refuse("the run's parent could not be protected");
    }
    #[cfg(target_os = "linux")]
    if rustix::process::set_child_subreaper(Some(rustix::process::getpid())).is_err() {
        return refuse("the run could not keep its descendants");
    }
    if rustix::process::chdir(run.cwd).is_err() {
        return refuse("the working directory could not be entered");
    }
    match rustix::process::getcwd(Vec::new()) {
        Ok(now) if now.as_bytes() == run.cwd.as_os_str().as_bytes() => {}
        _ => return refuse("the working directory changed after it was checked"),
    }
    let command = match &run.sandbox {
        Sandbox::Off => {
            let mut command = std::process::Command::new(run.program);
            command.args(run.rest);
            Ok(command)
        }
        Sandbox::Keys(reach) => crate::held::command(reach, run.program, run.rest),
    };
    let mut command = match command {
        Ok(command) => command,
        Err(why) => return crate::held::not_held(&why),
    };
    #[cfg(target_os = "linux")]
    if crate::helper_gone::end_with(run.helper).is_none() {
        return refuse("the helper is gone, or could not be watched");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = run.helper;
    #[cfg(target_os = "linux")]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return not_started(&error),
    };
    let Ok(pid) = i32::try_from(child.id()) else {
        return EXEC_FAILED;
    };
    // The handle is never waited on: `supervise` reaps every child by pid.
    drop(child);
    crate::supervise::name(&format!("bmaP{pid}"));
    crate::supervise::quiet_streams();
    crate::supervise::supervise(pid)
}

#[cfg(not(unix))]
fn start(run: &Run<'_>) -> i32 {
    let _ = (run.helper, run.cwd, &run.sandbox, run.program, run.rest);
    eprintln!("buffmyagent: runs are not supported on this system yet (X_HELPER_UNSUPPORTED)");
    REFUSED
}

#[cfg(test)]
#[path = "trampoline_tests.rs"]
mod tests;
