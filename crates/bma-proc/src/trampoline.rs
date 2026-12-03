//! The trampoline: the first process of every run, the helper binary itself under a hidden
//! command. `unsafe` is forbidden in this workspace, so there is no `pre_exec` hook: the
//! child-side setup is done here, in a process of its own, which then becomes the program.
//!
//! ```text
//! <helper> __bma-run-trampoline --cwd <dir> --sandbox off -- <program> [args...]
//! ```
//!
//! 1. `setsid()`: the run leads a new session and group (the run-handle gate of slice 08
//!    requires it, and the stop signals that group and session).
//! 2. Linux: become a child subreaper, kept across `exec`: a descendant that double-forks to
//!    escape stays a descendant of the run.
//! 3. `chdir(<dir>)`, then `getcwd()` must equal `<dir>`: a directory swapped for a link
//!    between the daemon's check and here is refused.
//! 4. The sandbox hook (`105/12` applies its mode here; `off` does nothing).
//! 5. `exec` the program, with the environment the daemon built (already cleared).
//!
//! Returns only on failure, with the exit status to use: [`REFUSED`] for a refused step,
//! [`EXEC_FAILED`] when the program could not be executed. Nothing it was given is printed.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The hidden command the helper binary routes to [`run`].
pub const COMMAND: &str = "__bma-run-trampoline";
/// Exit status: a step before `exec` was refused (session, directory, sandbox, arguments).
pub const REFUSED: i32 = 121;
/// Exit status: the program could not be executed.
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

/// Runs the trampoline over `args` (everything after the executable's own name). Never returns
/// when the program starts.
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
    use std::os::unix::process::CommandExt;

    if rustix::process::setsid().is_err() {
        return refuse("a new session could not be made");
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
    let error = std::process::Command::new(program).args(rest).exec();
    eprintln!(
        "buffmyagent: the run's program could not be started ({:?})",
        error.kind()
    );
    EXEC_FAILED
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
