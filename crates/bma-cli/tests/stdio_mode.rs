//! `buffmyagent stdio reach mode`: a server is kept closer without a question and less close only
//! after one, and what `stdio reach` and `status` say of a mode is what a start does with it. Made-up
//! directories, as in `stdio.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

#[cfg(target_os = "linux")]
#[path = "../../bma-sandbox/tests/support/hidden.rs"]
mod hidden;

use std::sync::{Arc, Mutex};

use bma_cli::cmd::confirm::Confirm;
use bma_cli::cmd::stdio::run_with;
use bma_cli::cmd::stdio_mode;
use bma_cli::{Env, exit};
use bma_mcphost::asked::Asked;
use bma_mcphost::local::{self, Allowed, Approval, Local, WriteError};
use bma_mcphost::pin::Runner;
use bma_sandbox::{Exception, Mode};
use bma_types::{Code, ConnectionId};

const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";

/// An enrolment `acme` of someone whose home is empty.
struct Machine {
    _dir: tempfile::TempDir,
    env: Env,
}

/// Somebody who answers `answer`, and what they were asked.
struct Person(bool, Mutex<Vec<String>>);

impl Confirm for Person {
    fn confirm(&self, what: &[String]) -> Result<(), Code> {
        self.1.lock().unwrap().extend(what.iter().cloned());
        self.0.then_some(()).ok_or(Code::HelperApprovalRefused)
    }
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        for folder in ["config/enrolments/acme", "state/acme", "home"] {
            std::fs::create_dir_all(at.join(folder)).unwrap();
        }
        let env = Env {
            origin: "https://app.example.com".into(),
            config_dir: at.join("config"),
            state_dir: at.join("state"),
            daemon_socket: at.join("no-daemon.sock"),
            home: Some(at.join("home")),
            in_run: false,
        };
        let machine = Self { _dir: dir, env };
        let key = bma_approval::sealed::MacKey::new([5; 32]);
        bma_approval::file_keys::install(&machine.enrolment(), Arc::new(key));
        machine
    }

    fn enrolment(&self) -> std::path::PathBuf {
        self.env.config_dir.join("enrolments/acme")
    }

    fn settings(&self) -> Local {
        Local::load(&self.enrolment()).unwrap()
    }

    /// Runs `stdio reach mode <connection> <mode>`; answers its status and what was asked.
    fn mode(&self, mode: &str, answer: bool) -> (i32, String) {
        let person = Person(answer, Mutex::default());
        let words = ["reach", "mode", CONNECTION, mode];
        let status = run_with(&words, &self.env, &person);
        (status, person.1.into_inner().unwrap().join("\n"))
    }
}

fn connection() -> ConnectionId {
    CONNECTION.parse().unwrap()
}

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

/// What the person reads of the one server that is kept to a mode.
fn said(machine: &Machine) -> String {
    let asked = stdio_mode::asked(&machine.env, "acme");
    let lines = stdio_mode::lines(&machine.settings(), &asked);
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines.concat()
}

fn approve(machine: &Machine) {
    let integrity = format!("sha256:{}", "ab".repeat(32));
    let (runner, package) = (Runner::Binary, "/opt/example/server");
    let pin = Approval::new(connection(), runner, package, "1.0.0", &integrity);
    assert!(local::add_pin(&machine.enrolment(), &pin).unwrap());
}

/// The definition is in the cloud. What it asked for last is told here, by whom, and only of a server
/// that may run.
#[test]
fn a_mode_the_definition_asks_for_is_told_and_who_asked() {
    let machine = Machine::new();
    let definition = Asked::new(&machine.env.state_dir.join("acme"));
    let none = || stdio_mode::asked(&machine.env, "acme").is_empty();
    assert!(none());
    definition.note(connection(), Mode::Fs);
    let asked = stdio_mode::asked(&machine.env, "acme");
    let lines = || stdio_mode::lines(&machine.settings(), &asked);
    assert!(lines().is_empty(), "nobody approved it: {:?}", lines());
    approve(&machine);
    let line = said(&machine);
    assert!(
        line.contains("the mode fs, its definition asks for it"),
        "{line}"
    );
    machine.mode("fs_nonet", false);
    let line = said(&machine);
    assert!(line.contains("the mode fs_nonet, you chose it"), "{line}");
    assert!(line.contains("its definition asks for fs"), "{line}");
    machine.mode("fs", true);
    let line = said(&machine);
    assert!(
        line.contains("you chose it and its definition asks for it"),
        "{line}"
    );
    definition.note(connection(), Mode::FsNonet);
    let line = said(&machine);
    assert!(
        line.contains("the mode fs_nonet, its definition asks for it"),
        "{line}"
    );
    assert!(line.contains("you chose fs"), "{line}");
    machine.mode("none", true);
    assert!(said(&machine).contains("the mode fs_nonet, its definition asks for it"));
    definition.note(connection(), Mode::None);
    assert!(none());
}

#[test]
fn a_mode_no_server_gets_here_is_said_to_start_none() {
    let machine = Machine::new();
    machine.mode("fs_nonet", false);
    let starts = |line: &str| !line.contains("DOES NOT START");
    let line = said(&machine);
    assert_eq!(starts(&line), !bma_sandbox::modes().is_empty(), "{line}");
    assert!(!starts(&line) || line.contains("has no network"), "{line}");

    let dir = machine.enrolment();
    if bma_sandbox::modes().is_empty() {
        return;
    }
    let own = Allowed::new(connection(), Exception::OwnSockets);
    local::allow(&dir, own).unwrap();
    let line = said(&machine);
    assert_eq!(starts(&line), bma_sandbox::sockets_one_by_one(), "{line}");
    local::disallow(&dir, connection(), None).unwrap();

    let integrity = format!("sha512-{}==", "A".repeat(86));
    let mut pin = Approval::new(
        connection(),
        Runner::Npx,
        "example-server",
        "1.0.0",
        &integrity,
    );
    pin.lock = Some("ab".repeat(32));
    pin.install_scripts = true;
    local::add_pin(&dir, &pin).unwrap();
    assert!(said(&machine).contains("they need the network"));
    // Without its scripts, or with a network, it starts.
    pin.install_scripts = false;
    local::add_pin(&dir, &pin).unwrap();
    assert!(starts(&said(&machine)));
    local::remove_pins(&dir, connection()).unwrap();
    pin.install_scripts = true;
    local::add_pin(&dir, &pin).unwrap();
    machine.mode("fs", true);
    assert!(starts(&said(&machine)));
}

#[cfg(target_os = "linux")]
#[test]
fn on_a_kernel_that_holds_nothing_it_is_unprotected_and_a_mode_starts_nothing() {
    use bma_cli::cmd::stdio_stands;
    use hidden::{Lacks, on_a_kernel_without};

    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, || {
            let machine = Machine::new();
            let stands = || stdio_stands::stands(&machine.settings(), &machine.env);
            assert!(stands().contains("no server starts until you agree"));
            let yes = Person(true, Mutex::default());
            let agreed = run_with(&["reach", "agree"], &machine.env, &yes);
            assert_eq!(agreed, exit::OK);
            assert!(stands().contains("NOT PROTECTED"), "{}", stands());
            machine.mode("fs", false);
            assert!(said(&machine).contains("DOES NOT START in the mode fs"));
        });
    }
}

/// The kernel has the rules, and this time they could not be tried: there is nothing to agree to,
/// and what was agreed to of such a machine would hold for one that has them.
#[cfg(target_os = "linux")]
#[test]
fn nobody_is_asked_to_agree_to_a_trial_that_failed() {
    use bma_cli::cmd::stdio_stands;
    use hidden::{Full, on_a_full_machine};

    if bma_sandbox::here().is_err() {
        eprintln!("skipped: this kernel holds nothing");
        return;
    }
    for full in Full::ALL {
        on_a_full_machine(full, || {
            let machine = Machine::new();
            let yes = Person(true, Mutex::default());
            let agreed = run_with(&["reach", "agree"], &machine.env, &yes);
            assert_eq!(agreed, exit::REFUSED);
            assert!(yes.1.into_inner().unwrap().is_empty());
            assert!(!machine.settings().unprotected());
            let stands = stdio_stands::stands(&machine.settings(), &machine.env);
            assert!(
                stands.contains("none starts") && !stands.contains("agree"),
                "{stands}"
            );
        });
    }
}
