//! A person at this machine confirms what a command that widens what the helper will do is about
//! to write: a runner turned on, a pin, a directory or registry listed (`stdio`), a gate set
//! replaced or strict mode off (`gates`), approvers re-sealed (`approvers repair`), a local mark
//! (`local add`), a team grant (`egress grants on`).
//!
//! | Situation | Answer |
//! |---|---|
//! | inside a helper run (`BMA_RUN_HANDLE` set, [`crate::Env::in_run`]) | refused: an agent never approves for itself |
//! | no controlling terminal (`/dev/tty` does not open: a pipe, a service, a headless agent) | refused |
//! | the lines shown on the terminal, `y` or `yes` typed there within 10 minutes | confirmed |
//! | anything else | refused |
//!
//! Standard input is never read for the answer: a script that pipes `yes` into the command
//! answers nothing. There is no flag that skips the question; a fleet path is an owner decision.
//! A command that only narrows (`runners off`, `pins remove`, `grants off`, `local remove`,
//! `approvers remove`, `stop-all`) does not ask.

use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use bma_types::Code;

use crate::Env;
use crate::cmd::printable::{printable, say};

/// How long the question waits.
pub const WAIT: Duration = Duration::from_secs(600);

/// Who confirms a write: the terminal for the CLI, a fake in a test of a command's library
/// function.
pub trait Confirm: Send + Sync {
    /// `Ok` once a person confirmed `what`, one line each.
    ///
    /// # Errors
    ///
    /// `X_HELPER_APPROVAL_REFUSED` when nobody did.
    fn confirm(&self, what: &[String]) -> Result<(), Code>;
}

/// The controlling terminal of this process.
#[derive(Clone, Copy, Debug)]
pub struct Terminal {
    in_run: bool,
}

impl Terminal {
    /// The terminal of the command `env` describes.
    #[must_use]
    pub fn of(env: &Env) -> Self {
        Self { in_run: env.in_run }
    }
}

impl Confirm for Terminal {
    fn confirm(&self, what: &[String]) -> Result<(), Code> {
        if self.in_run {
            say(
                "buffmyagent: this changes what the helper may do: run it yourself, outside a helper run",
            );
            return Err(Code::HelperApprovalRefused);
        }
        at_the_machine(what)
    }
}

/// Shows `what` on the controlling terminal and asks y/N there.
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` with no controlling terminal, on any answer but `y` or `yes`, or
/// after [`WAIT`].
pub fn at_the_machine(what: &[String]) -> Result<(), Code> {
    let refused = || Code::HelperApprovalRefused;
    let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        say(
            "buffmyagent: this changes what the helper may do: run it at a terminal on this machine",
        );
        return Err(refused());
    };
    let mut text = String::from("This will be written:\n");
    for line in what {
        text.push_str("  ");
        text.push_str(&printable(line));
        text.push('\n');
    }
    text.push_str("Write it? [y/N] ");
    tty.write_all(text.as_bytes()).map_err(|_| refused())?;
    tty.flush().map_err(|_| refused())?;
    let reader = tty.try_clone().map_err(|_| refused())?;
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = BufReader::new(reader).read_line(&mut line);
        let _ = send.send(read.map(|_| line));
    });
    match answer.recv_timeout(WAIT) {
        Ok(Ok(line)) if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") => Ok(()),
        _ => Err(refused()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inside_a_run_nothing_is_asked_and_the_write_is_refused() {
        let terminal = Terminal { in_run: true };
        assert_eq!(
            terminal.confirm(&["turn on runner npx".to_owned()]),
            Err(Code::HelperApprovalRefused)
        );
    }
}
