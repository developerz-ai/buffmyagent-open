//! What `buffmyagent stdio reach` and `status` say of a server: what a start of it does. Made-up
//! directories, as in `stdio.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

#[cfg(target_os = "linux")]
#[path = "../../bma-sandbox/tests/support/hidden.rs"]
mod hidden;
mod support;

use bma_cli::cmd::stdio_stands::Here;
use bma_cli::cmd::{stdio_mode, stdio_reach};
use bma_mcphost::asked::Asked;
use bma_mcphost::local::{self, Allowed, Approval};
use bma_mcphost::pin::Runner;
use bma_sandbox::{Exception, Mode};
use support::{Machine, connection};

/// What the person reads of the servers that are kept to a mode.
fn lines(machine: &Machine) -> Vec<String> {
    let asked = stdio_mode::asked(&machine.env, "acme");
    stdio_mode::lines(&Here::look(&machine.env), &machine.settings(), &asked)
}

/// What they read of the only one.
fn said(machine: &Machine) -> String {
    let lines = lines(machine);
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines.concat()
}

/// They agree to what this machine leaves open: without that no server starts.
fn agree(machine: &Machine) {
    let open = bma_sandbox::here().unwrap_or_default();
    local::agree(&machine.enrolment(), &open, false).unwrap();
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
    let asks = |mode| definition.note(&machine.settings(), connection(), mode);
    asks(Mode::Fs);
    assert!(none(), "nobody approved it");
    approve(&machine);
    asks(Mode::Fs);
    // Nor is it told of one that is approved no more.
    local::remove_pins(&machine.enrolment(), connection()).unwrap();
    assert!(
        !none() && lines(&machine).is_empty(),
        "{:?}",
        lines(&machine)
    );
    approve(&machine);
    agree(&machine);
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
    asks(Mode::FsNonet);
    let line = said(&machine);
    assert!(
        line.contains("the mode fs_nonet, its definition asks for it"),
        "{line}"
    );
    assert!(line.contains("you chose fs"), "{line}");
    machine.mode("none", true);
    assert!(said(&machine).contains("the mode fs_nonet, its definition asks for it"));
    asks(Mode::None);
    assert!(none());
}

#[test]
fn a_mode_no_server_gets_here_is_said_to_start_none() {
    let machine = Machine::new();
    agree(&machine);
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

/// `stdio reach` begins with what stands in the way of every server. A line on one of them does not
/// say that it starts.
#[cfg(target_os = "linux")]
#[test]
fn a_server_that_starts_nowhere_is_not_said_to_be_kept() {
    use std::os::unix::fs::PermissionsExt;

    let machine = Machine::new();
    machine.mode("fs", false);
    let open = bma_sandbox::here();
    if open.is_err() {
        eprintln!("skipped: this kernel holds nothing");
        return;
    }
    let waits = said(&machine).contains("until you agree");
    assert_eq!(waits, open.is_ok_and(|open| !open.is_empty()));
    agree(&machine);
    assert!(said(&machine).contains("is kept to the mode fs"));
    // A key with a second name.
    let ssh = machine.env.home.as_ref().unwrap().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    std::fs::write(ssh.join("id"), "x").unwrap();
    std::fs::hard_link(ssh.join("id"), ssh.join("again")).unwrap();
    let line = said(&machine);
    assert!(line.contains("DOES NOT START in the mode fs"), "{line}");
    std::fs::remove_file(ssh.join("again")).unwrap();
    assert!(said(&machine).contains("is kept to the mode fs"));
    // Keys that lie behind a link, where nobody can look: only who may read that place starts.
    let company = ssh.parent().unwrap().parent().unwrap().join("company");
    std::fs::create_dir(&company).unwrap();
    std::os::unix::fs::symlink(&company, ssh.join("work")).unwrap();
    let readable = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&company, mode).unwrap();
    };
    readable(0o000);
    let closed = said(&machine);
    let read = Allowed::new(connection(), Exception::Read(company.clone()));
    local::allow(&machine.enrolment(), read).unwrap();
    let opened = said(&machine);
    readable(0o700);
    assert!(closed.contains("DOES NOT START in the mode fs"), "{closed}");
    assert!(opened.contains("is kept to the mode fs"), "{opened}");
}

/// One that asks for a mode does not run in a container: it does not start.
#[test]
fn a_container_is_told_of_only_where_one_can_start() {
    let machine = Machine::new();
    let dir = machine.enrolment();
    let digest = format!("sha256:{}", "cd".repeat(32));
    let image = format!("example/server@{digest}");
    let pin = Approval::new(connection(), Runner::Docker, &image, "1.0", &digest);
    local::set_runner(&dir, Runner::Docker, true).unwrap();
    local::add_pin(&dir, &pin).unwrap();
    let told = || {
        let asked = stdio_mode::asked(&machine.env, "acme");
        stdio_reach::containers(&machine.settings(), &asked)
    };
    assert_eq!(told().len(), 1);
    machine.mode("fs", false);
    assert!(told().is_empty(), "{:?}", told());
    assert!(said(&machine).contains("it runs in a container"));
    machine.mode("none", true);
    assert_eq!(told().len(), 1);
    let definition = Asked::new(&machine.env.state_dir.join("acme"));
    definition.note(&machine.settings(), connection(), Mode::Fs);
    assert!(told().is_empty(), "{:?}", told());
}

#[cfg(target_os = "linux")]
#[test]
fn on_a_kernel_that_holds_nothing_it_is_unprotected_and_a_mode_starts_nothing() {
    use bma_cli::cmd::stdio::run_with;
    use bma_cli::exit;
    use hidden::{Lacks, on_a_kernel_without};
    use support::Person;

    for lacks in [Lacks::Landlock, Lacks::Filters] {
        on_a_kernel_without(lacks, || {
            let machine = Machine::new();
            let stands = || Here::look(&machine.env).stands(&machine.settings());
            assert!(stands().contains("no server starts until you agree"));
            let yes = Person(true, std::sync::Mutex::default());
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
    use bma_cli::cmd::stdio::run_with;
    use bma_cli::exit;
    use hidden::{Full, on_a_full_machine};
    use support::Person;

    if bma_sandbox::here().is_err() {
        eprintln!("skipped: this kernel holds nothing");
        return;
    }
    for full in Full::ALL {
        on_a_full_machine(full, || {
            let machine = Machine::new();
            let yes = Person(true, std::sync::Mutex::default());
            let agreed = run_with(&["reach", "agree"], &machine.env, &yes);
            assert_eq!(agreed, exit::REFUSED);
            assert!(yes.1.into_inner().unwrap().is_empty());
            assert!(!machine.settings().unprotected());
            let stands = Here::look(&machine.env).stands(&machine.settings());
            assert!(
                stands.contains("none starts") && !stands.contains("agree"),
                "{stands}"
            );
        });
    }
}
