//! The trampoline's life after the program starts (see [`crate::trampoline`], steps 5 and 6):
//! reap every child, name itself after the program's state, and read that name back.

use crate::trampoline::EXEC_FAILED;

/// Reaps every child until none is left; answers the program's status.
#[cfg(unix)]
pub(crate) fn supervise(program: i32) -> i32 {
    use rustix::process::{WaitOptions, wait};
    let mut status = EXEC_FAILED;
    loop {
        // Any child (`wait`, pid -1): the program leads its own group, and orphans are in any.
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, end))) if pid.as_raw_nonzero().get() == program => {
                status = match (end.exit_status(), end.terminating_signal()) {
                    (Some(code), _) => {
                        name(&format!("bmaX{code}"));
                        code
                    }
                    (None, Some(signal)) => {
                        name(&format!("bmaS{signal}"));
                        128 + signal
                    }
                    (None, None) => EXEC_FAILED,
                };
            }
            Err(rustix::io::Errno::INTR) | Ok(Some(_)) => {}
            Ok(None) | Err(_) => return status,
        }
    }
}

/// Names this process (its `comm`, 15 bytes at most). Linux only; a failure leaves the name.
pub(crate) fn name(text: &str) {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::ffi::CString::new(text) {
        let _ = rustix::thread::set_name(&text);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = text;
}

/// Points this process's own standard streams at `/dev/null`, so it holds none of the run's
/// pipes open after the program ends.
#[cfg(unix)]
pub(crate) fn quiet_streams() {
    if let Ok(null) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
    {
        let _ = rustix::stdio::dup2_stdin(&null);
        let _ = rustix::stdio::dup2_stdout(&null);
        let _ = rustix::stdio::dup2_stderr(&null);
    }
}

/// How a run's program ended, read from its trampoline's name: `None` while it runs, or when
/// the name is not a trampoline's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramEnd {
    /// It runs (`bmaP<pid>`).
    Running(i32),
    /// It exited with this code.
    Exited(i32),
    /// A signal ended it.
    Signalled(i32),
}

/// Reads a trampoline's name (module docs, step 6).
#[must_use]
pub fn program_end(name: &str) -> Option<ProgramEnd> {
    let number = |rest: &str| rest.parse::<i32>().ok();
    match name.get(..4)? {
        "bmaP" => number(&name[4..]).map(ProgramEnd::Running),
        "bmaX" => number(&name[4..]).map(ProgramEnd::Exited),
        "bmaS" => number(&name[4..]).map(ProgramEnd::Signalled),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_read_back_and_others_are_not_a_trampoline() {
        assert_eq!(
            program_end("bmaP4194304"),
            Some(ProgramEnd::Running(4_194_304))
        );
        assert_eq!(program_end("bmaX0"), Some(ProgramEnd::Exited(0)));
        assert_eq!(program_end("bmaS9"), Some(ProgramEnd::Signalled(9)));
        for other in ["sh", "bmaQ1", "bmaX", "bmaXx", "", "bma", "bmaP-"] {
            assert_eq!(program_end(other), None, "{other}");
        }
    }
}
