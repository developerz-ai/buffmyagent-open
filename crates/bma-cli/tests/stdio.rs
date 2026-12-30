//! `buffmyagent stdio`: the only writer of an enrolment's `stdio.json`. Runners on and off, the
//! `binary` directories, pins approved and forgotten; a bad pin or a file that does not read is
//! refused and the file is left as it was. Made-up directories under `<worktree>/tmp/b/`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use bma_cli::cmd::confirm::Confirm;
use bma_cli::cmd::stdio::run_with;
use bma_cli::{Env, exit};
use bma_mcphost::local::{Local, STDIO_FILE};
use bma_mcphost::pin::Runner;
use bma_sandbox::Exception;
use bma_types::Code;

const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";

fn env() -> (tempfile::TempDir, Env) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/b");
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let dir = tempfile::Builder::new()
        .prefix("cli-")
        .tempdir_in(root)
        .unwrap();
    for sub in ["config/enrolments/acme", "state/acme", "bin"] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir.path().join(sub))
            .unwrap();
    }
    // As `buffmyagent stdio` does from the keystore: the file is sealed under this key.
    bma_approval::file_keys::install(
        &dir.path().join("config/enrolments/acme"),
        std::sync::Arc::new(bma_approval::sealed::MacKey::new([5; 32])),
    );
    let env = Env {
        origin: "https://app.example.com".into(),
        config_dir: dir.path().join("config"),
        state_dir: dir.path().join("state"),
        daemon_socket: dir.path().join("no-daemon.sock"),
        home: None,
        in_run: false,
    };
    (dir, env)
}

/// A person at the machine who answers `answer` and records what they were shown.
struct Person {
    answer: bool,
    shown: std::sync::Mutex<Vec<String>>,
}

impl Confirm for Person {
    fn confirm(&self, what: &[String]) -> Result<(), Code> {
        self.shown.lock().unwrap().extend(what.iter().cloned());
        if self.answer {
            Ok(())
        } else {
            Err(Code::HelperApprovalRefused)
        }
    }
}

fn person(answer: bool) -> Person {
    Person {
        answer,
        shown: std::sync::Mutex::new(Vec::new()),
    }
}

async fn stdio(env: &Env, words: &[&str]) -> i32 {
    run_with(words, env, &person(true))
}

const LOCK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn a_person_turns_runners_on_lists_a_directory_and_approves_a_pin() {
    let (dir, env) = env();
    let enrolment = env.config_dir.join("enrolments/acme");
    assert_eq!(stdio(&env, &["runners"]).await, exit::OK);
    assert_eq!(stdio(&env, &["runners", "on", "npx"]).await, exit::OK);
    assert_eq!(stdio(&env, &["runners", "on", "bash"]).await, exit::USAGE);
    let bin = dir.path().join("bin");
    let bin = bin.to_str().unwrap();
    assert_eq!(stdio(&env, &["dirs", "add", bin]).await, exit::OK);
    assert_eq!(stdio(&env, &["dirs", "add", "relative"]).await, exit::USAGE);
    let integrity = format!("sha512-{}==", "A".repeat(86));
    let add = [
        "pins",
        "add",
        CONNECTION,
        "npx",
        "example-server",
        "1.0.0",
        &integrity,
        "--arg",
        "--stdio",
        "--env",
        "API_TOKEN",
        "--lock",
        LOCK,
    ];
    assert_eq!(stdio(&env, &add).await, exit::OK);
    let settings = Local::load(&enrolment).unwrap();
    assert!(settings.runner_on(Runner::Npx));
    assert_eq!(settings.binary_dirs().len(), 1);
    assert_eq!(settings.pins().len(), 1);
    assert_eq!(settings.pins()[0].args, ["--stdio"]);
    assert_eq!(stdio(&env, &["pins"]).await, exit::OK);

    // A range, a denied variable: refused, nothing written.
    let before = std::fs::read(enrolment.join(STDIO_FILE)).unwrap();
    let range = [
        "pins",
        "add",
        CONNECTION,
        "npx",
        "example-server",
        "^1.0.0",
        &integrity,
    ];
    assert_eq!(stdio(&env, &range).await, exit::USAGE);
    let mut preload = add.to_vec();
    preload.extend(["--env", "LD_PRELOAD"]);
    assert_eq!(stdio(&env, &preload).await, exit::USAGE);
    assert_eq!(std::fs::read(enrolment.join(STDIO_FILE)).unwrap(), before);

    assert_eq!(stdio(&env, &["pins", "remove", CONNECTION]).await, exit::OK);
    assert!(Local::load(&enrolment).unwrap().pins().is_empty());
    assert_eq!(
        stdio(&env, &["runners", "off", "npx", "--org", "acme"]).await,
        exit::OK
    );
    assert!(!Local::load(&enrolment).unwrap().runner_on(Runner::Npx));
    assert_eq!(
        stdio(&env, &["runners", "--org", "nobody"]).await,
        exit::REFUSED
    );

    std::fs::write(enrolment.join(STDIO_FILE), b"[]").unwrap();
    assert_eq!(stdio(&env, &["runners"]).await, exit::REFUSED);
    assert_eq!(stdio(&env, &["runners", "on", "uvx"]).await, exit::REFUSED);
    assert_eq!(std::fs::read(enrolment.join(STDIO_FILE)).unwrap(), b"[]");
}

#[tokio::test]
async fn nothing_widens_without_a_person_and_inside_a_run_nothing_is_asked() {
    let (_dir, mut env) = env();
    let file = env.config_dir.join("enrolments/acme").join(STDIO_FILE);
    let no = person(false);
    assert_eq!(
        run_with(&["runners", "on", "npx"], &env, &no),
        exit::REFUSED
    );
    assert!(!file.exists(), "a refused change was written");
    assert_eq!(
        no.shown.lock().unwrap()[0],
        "acme: stdio MCP servers may run with npx"
    );
    // Inside a helper run the real terminal refuses before it asks anything.
    env.in_run = true;
    let terminal = bma_cli::cmd::confirm::Terminal::of(&env);
    assert_eq!(
        run_with(&["runners", "on", "npx"], &env, &terminal),
        exit::REFUSED
    );
    assert!(!file.exists());
    // Narrowing never asks.
    assert_eq!(
        run_with(&["runners", "off", "npx"], &env, &terminal),
        exit::OK
    );
    assert_eq!(run_with(&["runners"], &env, &terminal), exit::OK);
}

#[tokio::test]
async fn an_exception_is_the_persons_and_none_opens_the_helpers_own_files() {
    let (dir, env) = env();
    let enrolment = env.config_dir.join("enrolments/acme");
    let kept = || Local::load(&enrolment).unwrap().reach().to_vec();
    let company = dir.path().join("company");
    let company = company.to_str().unwrap();
    let allow = ["reach", "allow", CONNECTION, company];

    let no = person(false);
    assert_eq!(run_with(&allow, &env, &no), exit::REFUSED);
    assert!(no.shown.lock().unwrap()[0].contains(company));
    assert!(
        !enrolment.join(STDIO_FILE).exists(),
        "written without a yes"
    );

    assert_eq!(stdio(&env, &allow).await, exit::OK);
    assert_eq!(kept().len(), 1);
    assert_eq!(kept()[0].what, Exception::Read(company.into()));
    assert_eq!(stdio(&env, &["reach"]).await, exit::OK);

    // Nobody is asked for what is refused anyway.
    let own = env.state_dir.join("acme");
    let asked = person(true);
    for refused in [own.to_str().unwrap(), "not/absolute", "/home/ana/../ben"] {
        let words = ["reach", "allow", CONNECTION, refused];
        assert_eq!(run_with(&words, &env, &asked), exit::REFUSED, "{refused}");
        assert!(asked.shown.lock().unwrap().is_empty(), "{refused}");
    }
    assert_eq!(kept().len(), 1);

    // Sockets of its own are an exception without a place.
    let own = ["reach", "allow", CONNECTION, "--own-sockets"];
    assert_eq!(stdio(&env, &own).await, exit::OK);
    assert_eq!(kept()[1].what, Exception::OwnSockets);
    let remove = ["reach", "remove", CONNECTION, "--own-sockets"];
    assert_eq!(stdio(&env, &remove).await, exit::OK);
    assert_eq!(kept().len(), 1);

    // Taking it back narrows: no question.
    let no = person(false);
    let remove = ["reach", "remove", CONNECTION, company];
    assert_eq!(run_with(&remove, &env, &no), exit::OK);
    assert!(kept().is_empty() && no.shown.lock().unwrap().is_empty());
}

/// Wherever it lies: in a long home that is not the state directory.
#[tokio::test]
async fn no_exception_opens_the_daemons_socket() {
    let (dir, env) = env();
    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&env.daemon_socket, &link).unwrap();
    let asked = person(true);
    for socket in [&env.daemon_socket, &link] {
        let socket = socket.to_str().unwrap();
        let words = ["reach", "allow", CONNECTION, socket, "--socket"];
        assert_eq!(run_with(&words, &env, &asked), exit::REFUSED, "{socket}");
    }
    assert!(asked.shown.lock().unwrap().is_empty());
}

#[tokio::test]
async fn agreeing_is_asked_and_only_for_what_this_machine_leaves_open() {
    let (_dir, env) = env();
    let enrolment = env.config_dir.join("enrolments/acme");
    let here = bma_sandbox::here();
    let nothing_open = here.as_ref().is_ok_and(Vec::is_empty);
    let no = person(false);
    let status = run_with(&["reach", "agree"], &env, &no);
    assert_eq!(status == exit::REFUSED, !nothing_open);
    assert_eq!(no.shown.lock().unwrap().is_empty(), nothing_open);
    assert_eq!(stdio(&env, &["reach", "agree"]).await, exit::OK);
    let settings = Local::load(&enrolment).unwrap_or_default();
    assert_eq!(settings.agreed(), here.as_deref().unwrap_or_default());
    // Only where nothing holds is it an agreement to run unprotected.
    assert_eq!(settings.unprotected(), here.is_err());
}
