//! A run under rules starts in two steps. The trampoline starts the helper binary once more; that
//! process enters the rules, for good, and then becomes the program (`exec`), under the same number.
//!
//! ```text
//! <helper> __bma-run-trampoline --rules <a reach> -- <program> [args...]
//! ```
//!
//! So the trampoline itself stays outside of them. From Linux 6.12 on, a program under rules sends no
//! signal to anybody outside, and so none to what watches over its run ([`crate::helper_gone`]).

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use bma_sandbox::{Reach, Why};

use crate::trampoline::COMMAND;

/// The second step, as its arguments tell it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Held<'a> {
    pub(crate) reach: Reach,
    pub(crate) program: &'a Path,
    pub(crate) rest: &'a [OsString],
}

pub(crate) fn parse(args: &[OsString]) -> Option<Held<'_>> {
    match args {
        [command, rules_flag, reach, dashes, program, rest @ ..]
            if command == COMMAND && rules_flag == "--rules" && dashes == "--" =>
        {
            let program = Path::new(program);
            program.is_absolute().then_some(Held {
                reach: Reach::from_arg(reach)?,
                program,
                rest,
            })
        }
        _ => None,
    }
}

/// The command that starts `program` under the rules of `reach`.
///
/// # Errors
///
/// [`Why::System`] where there are none yet, [`Why::Place`] for rules with a path that is no text.
pub(crate) fn command(reach: &Reach, program: &Path, rest: &[OsString]) -> Result<Command, Why> {
    if !cfg!(target_os = "linux") {
        return Err(Why::System);
    }
    // This binary, also when an update has put another one in its place.
    let mut command = Command::new("/proc/self/exe");
    command.args([COMMAND, "--rules"]).arg(reach.to_arg()?);
    command.arg("--").arg(program).args(rest);
    Ok(command)
}

/// Says that the rules cannot hold, and answers the status of such a run.
pub(crate) fn not_held(why: &Why) -> i32 {
    eprintln!(
        "buffmyagent: the run was not started: its rules cannot hold here, {} ({})",
        why.cause(),
        why.code()
    );
    crate::trampoline::NOT_HELD
}

/// Enters the rules and becomes the program. It returns only when one of the two failed.
#[cfg(unix)]
pub(crate) fn start(held: &Held<'_>) -> i32 {
    if let Err(why) = bma_sandbox::enter(&held.reach) {
        return not_held(&why);
    }
    let mut program = Command::new(held.program);
    let error = std::os::unix::process::CommandExt::exec(program.args(held.rest));
    crate::trampoline::not_started(&error)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn the_second_step_is_told_what_the_first_one_was_and_reads_no_other_shape() {
        let reach = Reach {
            home: "/w".into(),
            ..Reach::default()
        };
        let rest = [OsString::from("-c"), OsString::from("true")];
        let built = command(&reach, Path::new("/bin/sh"), &rest).unwrap();
        let words: Vec<OsString> = built.get_args().map(ToOwned::to_owned).collect();
        let told = Held {
            reach,
            program: Path::new("/bin/sh"),
            rest: &rest,
        };
        assert_eq!(parse(&words), Some(told));
        for (at, other) in [(0, "x"), (1, "--sandbox"), (2, "off"), (3, "-"), (4, "sh")] {
            let mut words = words.clone();
            words[at] = other.into();
            assert_eq!(parse(&words), None, "{words:?}");
            assert_eq!(crate::trampoline::run(&words), crate::trampoline::REFUSED);
        }
    }
}
