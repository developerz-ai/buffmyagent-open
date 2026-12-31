//! `buffmyagent stdio reach mode`: a server is kept closer without a question and less close only
//! after one. Made-up directories, as in `stdio.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use bma_cli::cmd::confirm::Confirm;
use bma_cli::cmd::stdio::run_with;
use bma_cli::exit;
use bma_mcphost::local::{self, WriteError};
use bma_sandbox::Mode;
use bma_types::Code;
use support::{CONNECTION, Machine, connection};

#[test]
fn closer_is_free_and_less_close_is_the_persons_to_say() {
    let machine = Machine::new();
    let kept = || machine.settings().mode(connection());
    assert_eq!(machine.mode("fs", false), (exit::OK, String::new()));
    assert_eq!(kept(), Mode::Fs);
    assert_eq!(machine.mode("fs_nonet", false), (exit::OK, String::new()));
    assert_eq!(kept(), Mode::FsNonet);

    let (status, asked) = machine.mode("fs", false);
    assert_eq!((status, kept()), (exit::REFUSED, Mode::FsNonet));
    assert!(asked.contains("fs instead of fs_nonet"), "{asked}");
    assert!(asked.contains("reaches the network"), "{asked}");
    let (status, asked) = machine.mode("none", true);
    assert_eq!((status, kept()), (exit::OK, Mode::None));
    assert!(asked.contains("visible folders of your home"), "{asked}");
    assert!(machine.settings().modes().is_empty());

    for unknown in ["off", "FS", "strict"] {
        assert_eq!(machine.mode(unknown, true).0, exit::USAGE, "{unknown}");
    }
}

/// Somebody who says yes, and at another terminal keeps the server closer before they do.
struct Slow<'a>(&'a Machine);

impl Confirm for Slow<'_> {
    fn confirm(&self, _: &[String]) -> Result<(), Code> {
        assert_eq!(self.0.mode("fs_nonet", false).0, exit::OK);
        Ok(())
    }
}

/// The yes was for another mode than the one it would take away.
#[test]
fn a_question_that_waited_loosens_nothing_that_was_chosen_meanwhile() {
    let machine = Machine::new();
    let kept = || machine.settings().mode(connection());
    machine.mode("fs", false);
    let words = ["reach", "mode", CONNECTION, "none"];
    let status = run_with(&words, &machine.env, &Slow(&machine));
    assert_eq!((status, kept()), (exit::REFUSED, Mode::FsNonet));
    // Closer than what was seen, so without a question, and less close than what is there now.
    let dir = machine.enrolment();
    let written = local::set_mode(&dir, connection(), Mode::None, Mode::Fs);
    assert!(matches!(written, Err(WriteError::Changed)), "{written:?}");
    assert_eq!(kept(), Mode::FsNonet);
    // Asked again, about what is there, it is theirs to say.
    assert_eq!(machine.mode("none", true).0, exit::OK);
    assert_eq!(kept(), Mode::None);
}
