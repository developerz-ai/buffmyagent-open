//! The trampoline: the first process of every run, the helper binary itself under a hidden
//! command, and the run's parent for its whole life. `unsafe` is forbidden in this workspace, so
//! there is no `pre_exec` hook: the setup is done here, in a process of its own.
//!
//! ```text
//! <helper> __bma-run-trampoline --cwd <dir> --sandbox <off or a reach> -- <program> [args...]
//! ```
//!
//! 1. `setsid()`: the run leads a new session (the run-handle gate of slice 08 requires it).
//!    Linux: then not dumpable, so the program cannot trace its trampoline.
//! 2. Linux: become a child subreaper: every descendant that loses its parent, an escapee that
//!    calls `setsid()` included, is re-parented here, so every process of the run stays a
//!    descendant of this run's trampoline and of no other.
//! 3. `chdir(<dir>)`, then `getcwd()` must equal `<dir>`: a directory swapped for a link
//!    between the daemon's check and here is refused.
//! 4. The rules of the run's [`Sandbox`], for this process and all it starts ([`bma_sandbox`]). Where
//!    they cannot hold, nothing is started: [`NOT_HELD`].
//! 5. Spawn the program as its child, with the environment and the standard streams it was
//!    given. On Linux the program leads its own process group, so its `kill 0` never reaches
//!    the trampoline. The trampoline then names itself `bmaP<pid>` and swaps its own standard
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
    /// The person's keys are out of reach, everything else stays as it is.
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
    match parse(args) {
        Some((cwd, sandbox, program, rest)) => start(cwd, &sandbox, program, rest),
        None => refuse("the arguments are not a trampoline's"),
    }
}

fn parse(args: &[OsString]) -> Option<(&Path, Sandbox, &Path, &[OsString])> {
    match args {
        [
            command,
            cwd_flag,
            cwd,
            sandbox_flag,
            sandbox,
            dashes,
            program,
            rest @ ..,
        ] if command == COMMAND
            && cwd_flag == "--cwd"
            && sandbox_flag == "--sandbox"
            && dashes == "--" =>
        {
            let (cwd, program) = (Path::new(cwd), Path::new(program));
            (cwd.is_absolute() && program.is_absolute()).then_some((
                cwd,
                Sandbox::parse(sandbox)?,
                program,
                rest,
            ))
        }
        _ => None,
    }
}

fn refuse(why: &str) -> i32 {
    eprintln!("buffmyagent: the run was not started: {why} (X_HELPER_PATH_REFUSED)");
    REFUSED
}

#[cfg(unix)]
fn start(cwd: &Path, sandbox: &Sandbox, program: &Path, rest: &[OsString]) -> i32 {
    use std::os::unix::ffi::OsStrExt;

    if rustix::process::setsid().is_err() {
        return refuse("a new session could not be made");
    }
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
    if rustix::process::chdir(cwd).is_err() {
        return refuse("the working directory could not be entered");
    }
    match rustix::process::getcwd(Vec::new()) {
        Ok(now) if now.as_bytes() == cwd.as_os_str().as_bytes() => {}
        _ => return refuse("the working directory changed after it was checked"),
    }
    if let Sandbox::Keys(reach) = sandbox
        && let Err(why) = bma_sandbox::enter(reach)
    {
        eprintln!(
            "buffmyagent: the run was not started: its rules cannot hold here, {} ({})",
            why.cause(),
            why.code()
        );
        return NOT_HELD;
    }
    let mut command = std::process::Command::new(program);
    command.args(rest);
    #[cfg(target_os = "linux")]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!(
                "buffmyagent: the run's program could not be started ({:?})",
                error.kind()
            );
            return EXEC_FAILED;
        }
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
fn start(_cwd: &Path, _sandbox: &Sandbox, _program: &Path, _rest: &[OsString]) -> i32 {
    eprintln!("buffmyagent: runs are not supported on this system yet (X_HELPER_UNSUPPORTED)");
    REFUSED
}

#[cfg(test)]
mod tests {
    use super::*;

    // Absolute paths on this system: a Unix one has no drive on Windows.
    #[cfg(unix)]
    const W: &str = "/w";
    #[cfg(unix)]
    const SH: &str = "/bin/sh";
    #[cfg(windows)]
    const W: &str = r"C:\w";
    #[cfg(windows)]
    const SH: &str = r"C:\bin\sh.exe";

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_the_exact_shape_parses() {
        let good = os(&[COMMAND, "--cwd", W, "--sandbox", "off", "--", SH, "-c", "x"]);
        assert!(parse(&good).is_some());
        for bad in [
            os(&["other", "--cwd", W, "--sandbox", "off", "--", SH]),
            os(&[COMMAND, "--cwd", "w", "--sandbox", "off", "--", SH]),
            os(&[COMMAND, "--cwd", W, "--sandbox", "off", "--", "sh"]),
            os(&[COMMAND, "--cwd", W, "--sandbox", "strict", "--", SH]),
            os(&[COMMAND, "--cwd", W, "--sandbox", "off", SH]),
            os(&[COMMAND]),
        ] {
            assert!(parse(&bad).is_none(), "{bad:?}");
            assert_eq!(run(&bad), REFUSED);
        }
    }

    #[test]
    fn args_round_trip() {
        let built = args(
            Path::new(W),
            &Sandbox::Off,
            Path::new(SH),
            &os(&["-c", "true"]),
        )
        .unwrap();
        let (cwd, sandbox, program, rest) = parse(&built).unwrap();
        assert_eq!(
            (cwd, sandbox, program),
            (Path::new(W), Sandbox::Off, Path::new(SH))
        );
        assert_eq!(rest, os(&["-c", "true"]).as_slice());
    }

    #[test]
    fn a_reach_arrives_whole() {
        let reach = Reach {
            home: W.into(),
            runtime: Some(W.into()),
            own: vec![W.into()],
            program: vec![SH.into()],
            closed: vec![W.into()],
            keys: vec![W.into()],
            path: vec![W.into()],
            exceptions: vec![bma_sandbox::Exception::Read(SH.into())],
        };
        let keys = Sandbox::Keys(Box::new(reach));
        let built = args(Path::new(W), &keys, Path::new(SH), &[]).unwrap();
        assert_eq!(
            parse(&built),
            Some((Path::new(W), keys, Path::new(SH), [].as_slice()))
        );
    }
}
