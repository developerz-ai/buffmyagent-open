//! The trampoline: the first process of every run, the helper binary itself under a hidden
//! command, and the run's parent for its whole life. `unsafe` is forbidden in this workspace, so
//! there is no `pre_exec` hook: the setup is done here, in a process of its own.
//!
//! ```text
//! <helper> __bma-run-trampoline --cwd <dir> --sandbox off -- <program> [args...]
//! ```
//!
//! 1. `setsid()`: the run leads a new session (the run-handle gate of slice 08 requires it).
//!    Linux: then not dumpable, so the program cannot trace its trampoline.
//! 2. Linux: become a child subreaper: every descendant that loses its parent, an escapee that
//!    calls `setsid()` included, is re-parented here, so every process of the run stays a
//!    descendant of this run's trampoline and of no other.
//! 3. `chdir(<dir>)`, then `getcwd()` must equal `<dir>`: a directory swapped for a link
//!    between the daemon's check and here is refused.
//! 4. The sandbox hook (`105/12` applies its mode here; `off` does nothing).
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
//! Returns the exit status: [`REFUSED`] for a refused step, [`EXEC_FAILED`] when the program
//! could not be started, else the program's. Nothing it was given is printed.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The hidden command the helper binary routes to [`run`].
pub const COMMAND: &str = "__bma-run-trampoline";
/// Exit status: a step before `exec` was refused (session, directory, sandbox, arguments).
pub const REFUSED: i32 = 121;
/// Exit status: the program could not be started.
pub const EXEC_FAILED: i32 = 127;

/// The sandbox a run starts under. `105/12` adds its modes and applies them at the hook in
/// [`run`], after `chdir` and before `exec`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sandbox {
    /// No sandbox.
    #[default]
    Off,
}

impl Sandbox {
    pub(crate) fn as_arg(self) -> &'static str {
        match self {
            Sandbox::Off => "off",
        }
    }

    fn parse(arg: &OsStr) -> Option<Self> {
        (arg == "off").then_some(Sandbox::Off)
    }
}

/// The trampoline's argument list for one run, after the executable itself.
pub(crate) fn args(
    cwd: &Path,
    sandbox: Sandbox,
    program: &Path,
    rest: &[OsString],
) -> Vec<OsString> {
    let mut out: Vec<OsString> = vec![
        COMMAND.into(),
        "--cwd".into(),
        cwd.into(),
        "--sandbox".into(),
        sandbox.as_arg().into(),
        "--".into(),
        program.into(),
    ];
    out.extend(rest.iter().cloned());
    out
}

/// Runs the trampoline over `args` (everything after the executable's own name): returns once
/// the program and everything it started are gone.
#[must_use]
pub fn run(args: &[OsString]) -> i32 {
    match parse(args) {
        Some((cwd, sandbox, program, rest)) => start(cwd, sandbox, program, rest),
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
fn start(cwd: &Path, sandbox: Sandbox, program: &Path, rest: &[OsString]) -> i32 {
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
    match sandbox {
        // 105/12: apply the sandbox mode here.
        Sandbox::Off => {}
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
fn start(_cwd: &Path, _sandbox: Sandbox, _program: &Path, _rest: &[OsString]) -> i32 {
    eprintln!("buffmyagent: runs are not supported on this system yet (X_HELPER_UNSUPPORTED)");
    REFUSED
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_the_exact_shape_parses() {
        let good = os(&[
            COMMAND,
            "--cwd",
            "/w",
            "--sandbox",
            "off",
            "--",
            "/bin/sh",
            "-c",
            "x",
        ]);
        assert!(parse(&good).is_some());
        for bad in [
            os(&["other", "--cwd", "/w", "--sandbox", "off", "--", "/bin/sh"]),
            os(&[COMMAND, "--cwd", "w", "--sandbox", "off", "--", "/bin/sh"]),
            os(&[COMMAND, "--cwd", "/w", "--sandbox", "off", "--", "sh"]),
            os(&[
                COMMAND,
                "--cwd",
                "/w",
                "--sandbox",
                "strict",
                "--",
                "/bin/sh",
            ]),
            os(&[COMMAND, "--cwd", "/w", "--sandbox", "off", "/bin/sh"]),
            os(&[COMMAND]),
        ] {
            assert!(parse(&bad).is_none(), "{bad:?}");
            assert_eq!(run(&bad), REFUSED);
        }
    }

    #[test]
    fn args_round_trip() {
        let built = args(
            Path::new("/w"),
            Sandbox::Off,
            Path::new("/bin/sh"),
            &os(&["-c", "true"]),
        );
        let (cwd, sandbox, program, rest) = parse(&built).unwrap();
        assert_eq!(
            (cwd, sandbox, program),
            (Path::new("/w"), Sandbox::Off, Path::new("/bin/sh"))
        );
        assert_eq!(rest, os(&["-c", "true"]).as_slice());
    }
}
