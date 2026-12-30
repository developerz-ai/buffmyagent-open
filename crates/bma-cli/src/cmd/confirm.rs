//! A person at this machine confirms what a command that widens what the helper will do is about
//! to write: a runner turned on, a pin, a directory or registry listed (`stdio`), a gate set
//! replaced or strict mode off (`gates`), approvers re-sealed (`approvers repair`), a local mark
//! (`local add`), a team grant (`egress grants on`), a kill's pause lifted (`resume`).
//!
//! | Situation | Answer |
//! |---|---|
//! | inside a helper run (`BMA_RUN_HANDLE` set, [`crate::Env::in_run`]) | refused: an agent never approves for itself |
//! | a daemon runs that listens at another socket, or who listens here is not this user | refused, saying which |
//! | the running daemon says this process is in the session of a run it holds or, on Linux, below that run or the daemon itself (`am-i-in-a-run`), or a daemon runs and does not say | refused |
//! | no controlling terminal (`/dev/tty` does not open: a pipe, a service, a headless agent) | refused |
//! | the lines shown on the terminal, input typed before the question discarded (`tcflush`), then `y` or `yes` typed there within 10 minutes | confirmed |
//! | anything else | refused |
//!
//! Standard input is never read for the answer: a script that pipes `yes` into the command
//! answers nothing. There is no flag that skips the question; a fleet path is an owner decision.
//! A command that only narrows (`runners off`, `pins remove`, `grants off`, `local remove`,
//! `approvers remove`, `stop-all`) does not ask.
//!
//! What this stops: an accident, a piped `yes`, a headless run, a run's process (on Linux also
//! one that left the run's session), and (with the files sealed under the enrolment's MAC key) a process that writes the
//! file instead of asking. What it does not stop, until `105/12`'s sandbox denies a run the
//! config directory and the OS keystore: a process of this user that reads the MAC key from
//! `keys.bin` or the keystore and seals its own file, one that has another program of this user
//! (a service manager, say) start the command, or one that drives a pseudo-terminal (`script`,
//! `expect`) and answers there. It is a person's confirmation against mistakes and agents that
//! follow the rules, not a boundary against code running as this user.

use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use bma_daemon::ipc::{Unanswered, in_a_run_blocking};
use bma_types::Code;

use crate::Env;
use crate::cmd::common::{layout, unanswered};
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
#[derive(Clone, Debug)]
pub struct Terminal {
    env: Env,
}

impl Terminal {
    /// The terminal of the command `env` describes.
    #[must_use]
    pub fn of(env: &Env) -> Self {
        Self { env: env.clone() }
    }
}

impl Terminal {
    /// `Ok` when nothing says that this process is inside a helper run. The daemon knows its runs'
    /// sessions, which an environment variable a run may unset does not; one that listens
    /// elsewhere could not be asked, so it is not known.
    fn outside_a_run(&self) -> Result<(), Code> {
        let inside = if self.env.in_run {
            Ok(true)
        } else {
            in_a_run_blocking(&self.env.daemon_socket)
                .map_err(|why| why.or_elsewhere(&layout(&self.env)))
        };
        let why = match inside {
            Ok(false) | Err(Unanswered::NotRunning) => return Ok(()),
            Err(why @ (Unanswered::Elsewhere | Unanswered::NotOurs)) => unanswered(&self.env, why),
            Ok(true) | Err(Unanswered::Unconfirmed) => {
                "this changes what the helper may do: run it yourself, outside a helper run"
                    .to_owned()
            }
        };
        say(&format!("buffmyagent: {why}"));
        Err(Code::HelperApprovalRefused)
    }
}

impl Confirm for Terminal {
    fn confirm(&self, what: &[String]) -> Result<(), Code> {
        // Asked only when there is something to confirm.
        self.outside_a_run()?;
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
    // Whatever was typed before the question (or queued by a program ahead of it) is not an
    // answer to it.
    #[cfg(unix)]
    rustix::termios::tcflush(&tty, rustix::termios::QueueSelector::IFlush)
        .map_err(|_| refused())?;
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

    fn terminal(dir: &std::path::Path, in_run: bool) -> Terminal {
        Terminal::of(&Env {
            origin: "https://app.example.com".into(),
            config_dir: dir.join("c"),
            state_dir: dir.join("s"),
            daemon_socket: dir.join("no-daemon.sock"),
            home: None,
            in_run,
        })
    }

    #[test]
    fn inside_a_run_nothing_is_asked_and_the_write_is_refused() {
        let terminal = terminal(std::path::Path::new("/nonexistent"), true);
        assert_eq!(
            terminal.confirm(&["turn on runner npx".to_owned()]),
            Err(Code::HelperApprovalRefused)
        );
    }

    /// The daemon that could say whether the asker is inside a run listens somewhere else. Asked of
    /// the decision alone: with nobody in the way, the next step is a terminal.
    #[cfg(unix)]
    #[test]
    fn a_daemon_that_listens_elsewhere_is_no_leave_to_ask() {
        let dir = tempfile::tempdir().unwrap();
        let terminal = terminal(dir.path(), false);
        assert_eq!(terminal.outside_a_run(), Ok(()));
        let _held = layout(&terminal.env).lock().unwrap();
        assert_eq!(terminal.outside_a_run(), Err(Code::HelperApprovalRefused));
    }
}
