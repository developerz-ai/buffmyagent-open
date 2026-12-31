//! An enrolment on made-up directories, and the person at its machine.

use std::sync::{Arc, Mutex};

use bma_cli::Env;
use bma_cli::cmd::confirm::Confirm;
use bma_cli::cmd::stdio::run_with;
use bma_mcphost::local::Local;
use bma_types::{Code, ConnectionId};

pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";

/// An enrolment `acme` of someone whose home is empty.
pub struct Machine {
    _dir: tempfile::TempDir,
    pub env: Env,
}

/// Somebody who answers `answer`, and what they were asked.
pub struct Person(pub bool, pub Mutex<Vec<String>>);

impl Confirm for Person {
    fn confirm(&self, what: &[String]) -> Result<(), Code> {
        self.1.lock().unwrap().extend(what.iter().cloned());
        self.0.then_some(()).ok_or(Code::HelperApprovalRefused)
    }
}

impl Machine {
    pub fn new() -> Self {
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

    pub fn enrolment(&self) -> std::path::PathBuf {
        self.env.config_dir.join("enrolments/acme")
    }

    pub fn settings(&self) -> Local {
        Local::load(&self.enrolment()).unwrap()
    }

    /// Runs `stdio reach mode <connection> <mode>`; answers its status and what was asked.
    pub fn mode(&self, mode: &str, answer: bool) -> (i32, String) {
        let person = Person(answer, Mutex::default());
        let words = ["reach", "mode", CONNECTION, mode];
        let status = run_with(&words, &self.env, &person);
        (status, person.1.into_inner().unwrap().join("\n"))
    }
}

pub fn connection() -> ConnectionId {
    CONNECTION.parse().unwrap()
}
