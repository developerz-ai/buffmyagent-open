//! The helper as a service, from the commands a person types down to the service manager. The manager
//! is a stand-in: under the names of the real ones lies a script that notes what it was told, and
//! [`manage`] does it. It starts what the definition says, and starts it again when it ends with
//! another number than 0, which is what every definition asks for. As the real ones do, it passes over
//! a start while the helper before is not quite gone ([`LINGERS`]).
//!
//! What a manager starts belongs to nobody, and a helper that is started again and again would go on
//! after a test that failed. So [`manage`] is a task of the test, and what it started ends with it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

#[path = "support/release.rs"]
mod release;
mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_daemon::Layout;
use bma_daemon::install::remove;
use bma_daemon::keystore::FileKeys;
use release::{Channel, NEW, says, version};
use rustix::process::{Pid, Signal, kill_process};
use support::seed::enrol;
use support::{ORG_A, World};
use tokio::process::Child;
use tokio::task::JoinSet;

/// How long a manager still counts a helper as running that ended.
const LINGERS: Duration = Duration::from_millis(500);

/// With a file `broken` in the home folder it takes nothing. The words in the middle are launchd's: it
/// has an agent or has none, takes none of a name it has, and keeps one that is taken out until its
/// helper is gone ([`manage`] removes `loaded` then).
const MANAGER: &str = r#"#!/bin/sh
[ ! -e "$HOME/broken" ] || exit 1
case "$1" in
  print) [ -e "$HOME/loaded" ]; exit ;;
  bootstrap) [ ! -e "$HOME/loaded" ] || exit 5; : >"$HOME/loaded" ;;
  bootout | kill | kickstart) [ -e "$HOME/loaded" ] || exit 3 ;;
esac
echo "$*" >>"$HOME/told"
"#;
/// A shell that has not one of the variables the service was set up with: an empty one is none.
const BARE: [(&str, &str); 3] = [
    ("BMA_CONFIG_DIR", ""),
    ("BMA_STATE_DIR", ""),
    ("BMA_DAEMON_SOCKET", ""),
];

/// Does what the manager was told, until it is dropped: the helper it started is killed then.
async fn manage(world: Arc<World>, channel: Arc<Channel>, path: String) {
    let start = || {
        let mut command = channel.command(&world, &["run", "--service"]);
        command.env("PATH", &path).env("BMA_LOG", "error");
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(world.dir.join("service.log"));
        let child = command.stdout(Stdio::null()).stderr(log.unwrap()).spawn();
        Some(child.unwrap())
    };
    let (mut done, mut ends) = (0, String::new());
    let mut helper: Option<Child> = None;
    let mut gone: Option<Instant> = None;
    let mut taken_out = false;
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let told = std::fs::read_to_string(world.dir.join("told")).unwrap_or_default();
        for line in told.lines().skip(done) {
            done += 1;
            let is = |word: &str| line.split(' ').any(|said| said == word);
            if (is("start") || is("kickstart")) && helper.is_none() {
                helper = start();
            }
            taken_out |= is("bootout");
            let pid = helper.as_ref().and_then(Child::id);
            if let Some(pid) = pid.filter(|_| is("stop") || is("SIGTERM") || is("bootout")) {
                let pid = Pid::from_raw(pid.try_into().unwrap()).unwrap();
                kill_process(pid, Signal::TERM).unwrap();
            }
        }
        if taken_out && helper.is_none() {
            std::fs::remove_file(world.dir.join("loaded")).unwrap();
            taken_out = false;
        }
        if let Some(at) = gone {
            if Instant::now() > at {
                (helper, gone) = (None, None);
            }
            continue;
        }
        let ended = helper.as_mut().and_then(|child| child.try_wait().unwrap());
        if let Some(ended) = ended {
            let code = ended.code().unwrap_or(-1);
            ends.push_str(&format!("{code}\n"));
            std::fs::write(world.dir.join("ends"), &ends).unwrap();
            if code == 0 || taken_out {
                gone = Some(Instant::now() + LINGERS);
            } else {
                helper = start();
            }
        }
    }
}

/// A machine with a helper installed, a manager, and a channel that offers `program`.
struct Machine {
    world: Arc<World>,
    channel: Arc<Channel>,
    path: String,
    /// Aborted when this is dropped, by a test that failed too.
    _manager: JoinSet<()>,
}

impl Machine {
    async fn new(program: &[u8]) -> Self {
        let world = Arc::new(World::new().await);
        let channel = Arc::new(Channel::publish(&world, program).await);
        let tools = world.dir.join("tools");
        std::fs::create_dir(&tools).unwrap();
        for name in ["systemctl", "launchctl"] {
            std::fs::write(tools.join(name), MANAGER).unwrap();
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(tools.join(name), mode).unwrap();
        }
        let path = format!("{}:/usr/bin:/bin", tools.display());
        let mut manager = JoinSet::new();
        manager.spawn(manage(world.clone(), channel.clone(), path.clone()));
        Self {
            world,
            channel,
            path,
            _manager: manager,
        }
    }

    /// Runs a command: how it ended, and what it said.
    async fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        self.run_with(args, &[]).await
    }

    async fn run_with(&self, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String) {
        let mut command = self.channel.command(&self.world, args);
        command.env("PATH", &self.path).env("BMA_LOG", "error");
        command.current_dir(self.here());
        let ran = command.envs(env.iter().copied()).output().await.unwrap();
        let said = String::from_utf8([ran.stdout, ran.stderr].concat()).unwrap();
        (ran.status.code(), said)
    }

    /// Takes the enrolment `acme` away where `uninstall` cannot: it takes the keys out of the system's
    /// keystore too, and the home folder of a test has none. On Linux none answers, and `keys.bin` is all
    /// there is. Whether it is still there.
    async fn still_enrolled(&self) -> bool {
        if cfg!(target_os = "linux") {
            return true;
        }
        self.run(&["service", "stop"]).await;
        let (config, state) = (self.world.config(), self.world.state());
        let keys = FileKeys::open(&config).unwrap();
        remove(&Layout::new(config, state), &keys, "acme").unwrap();
        false
    }

    /// The empty folder every command starts in: what is written by a path that is not whole lands there.
    fn here(&self) -> PathBuf {
        let here = self.world.dir.join("here");
        std::fs::create_dir_all(&here).unwrap();
        here
    }

    fn definition(&self) -> PathBuf {
        self.world.dir.join(if cfg!(target_os = "macos") {
            "Library/LaunchAgents/com.buffmyagent.helper.plist"
        } else {
            ".config/systemd/user/buffmyagent.service"
        })
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.world.dir.join(name)).unwrap_or_default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_installs_starts_stops_and_removes_the_service() {
    let machine = Machine::new(b"").await;
    let (code, said) = machine.run(&["service", "start"]).await;
    assert_eq!(
        code,
        Some(4),
        "the install script goes on to enroll: {said}"
    );

    let (code, said) = machine.run(&["service", "install"]).await;
    assert_eq!(code, Some(0), "{said}");
    let definition = std::fs::read_to_string(machine.definition()).unwrap();
    let exe = machine.channel.exe();
    assert!(definition.contains(exe.to_str().unwrap()), "{definition}");
    assert!(definition.contains(&machine.path), "the PATH of the person");
    assert_eq!(machine.run(&["service", "status"]).await.0, Some(1));
    let (code, said) = machine.run(&["service", "stop"]).await;
    assert_eq!(
        code,
        Some(0),
        "nothing runs, and that is what was asked: {said}"
    );

    enrol(&machine.world, "acme", ORG_A, Vec::new());
    let (code, said) = machine.run(&["service", "start"]).await;
    assert_eq!(code, Some(0), "{said}");
    let _device = machine.world.node.accept().await;
    let (code, said) = machine.run(&["service", "status"]).await;
    assert_eq!(
        (code, said.contains("installed, and the helper runs")),
        (Some(0), true)
    );

    let (code, said) = machine.run(&["service", "stop"]).await;
    assert_eq!(code, Some(0), "{said}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        machine.read("ends"),
        "0\n",
        "told to stop, it is not started again"
    );

    let (code, said) = machine.run(&["service", "uninstall"]).await;
    assert_eq!(code, Some(0), "{said}");
    assert!(!machine.definition().exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_of_the_helper_changes_no_service_and_no_update() {
    let machine = Machine::new(b"").await;
    for args in [
        &["service", "install"][..],
        &["service", "uninstall"],
        &["update"],
        &["update", "auto", "off"],
        &["uninstall", "--yes"],
    ] {
        let run = [("BMA_RUN_HANDLE", "h")];
        let (code, said) = machine.run_with(args, &run).await;
        assert_eq!(code, Some(1), "{args:?}: {said}");
        assert!(said.contains("outside a helper run"), "{args:?}: {said}");
    }
    assert_eq!(machine.read("told"), "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_system_without_a_manager_says_so_and_keeps_no_definition() {
    let mut machine = Machine::new(b"").await;
    machine.path = "/nowhere".to_owned();
    let (code, said) = machine.run(&["service", "install"]).await;
    assert_eq!(code, Some(1));
    assert!(said.contains("cannot be a service here"), "{said}");
    assert!(!machine.definition().exists());
}

/// `service stop` does not call a helper stopped that somebody started at a terminal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_helper_started_by_hand_is_not_the_services_to_stop() {
    let machine = Machine::new(b"").await;
    enrol(&machine.world, "acme", ORG_A, Vec::new());
    let helper = machine.world.start();
    let _device = machine.world.node.accept().await;
    let (code, said) = machine.run(&["service", "stop"]).await;
    assert!(code == Some(1) && said.contains("did not start"), "{said}");
    let (code, said) = machine.run(&["service", "status"]).await;
    assert!(
        code == Some(0) && said.contains("started by hand"),
        "{said}"
    );
    assert!(helper.stop().await.success());
}

/// `buffmyagent update` while the service runs: the service tries the new version, and the person is
/// told how that ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_a_person_asks_for_is_tried_by_the_service() {
    for (trial, code, words) in [
        ("cat >/dev/null", 1, "did not connect"),
        (
            "echo online; cat >/dev/null",
            0,
            "connected and is installed",
        ),
    ] {
        // The one that is installed is started as the helper too, and has nothing to do.
        let new = version(&says(), "exit 0", trial);
        let machine = Machine::new(&new).await;
        enrol(&machine.world, "acme", ORG_A, Vec::new());
        let (off, said) = machine.run(&["update", "auto", "off"]).await;
        assert_eq!(off, Some(0), "{said}");
        machine.run(&["service", "install"]).await;
        machine.run(&["service", "start"]).await;
        let _device = machine.world.node.accept().await;
        while !machine.run(&["status"]).await.1.contains("tunnel online") {}

        let (ended, said) = machine.run(&["update", "--check"]).await;
        assert!(ended == Some(0) && said.contains(NEW), "{said}");
        let (ended, said) = machine.run(&["update"]).await;
        assert_eq!(ended, Some(code), "{said}");
        assert!(said.contains(words), "{said}");
        let installed = std::fs::read(machine.channel.exe()).unwrap();
        assert_eq!(installed == new, code == 0);
        machine.run(&["service", "stop"]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstall_leaves_nothing_but_what_is_not_the_helpers() {
    let machine = Machine::new(b"").await;
    let world = &machine.world;
    enrol(world, "acme", ORG_A, Vec::new());
    let bma = machine.channel.bin.join("bma");
    std::os::unix::fs::symlink("buffmyagent", &bma).unwrap();
    machine.run(&["service", "install"]).await;
    machine.run(&["service", "start"]).await;
    let _device = world.node.accept().await;
    std::fs::write(world.state().join("mine.txt"), "a file of the person").unwrap();

    let (code, said) = machine.run(&["uninstall"]).await;
    assert_eq!(code, Some(1), "nobody said yes: {said}");
    assert!(machine.channel.exe().exists() && machine.definition().exists());

    let enrolled = machine.still_enrolled().await;
    let (code, said) = machine.run(&["uninstall", "--yes"]).await;
    assert_eq!(code, Some(0), "{said}");
    let told = said.contains("acme") && said.contains("revoke this helper in the web app");
    assert_eq!(told, enrolled, "{said}");
    assert!(said.contains("(not empty)"), "{said}");
    assert!(!world.config().exists(), "keys and enrolments");
    assert!(!machine.definition().exists() && !machine.channel.exe().exists());
    assert!(std::fs::symlink_metadata(&bma).is_err());
    let left: Vec<_> = std::fs::read_dir(world.state())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["mine.txt"]);
}

/// The commands act on the helper the service runs, and look where that one looks: from a shell that
/// says nothing of its folders, and from one that names others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_from_another_shell_finds_the_helper_of_the_service() {
    let new = version(&says(), "exit 0", "exit 1");
    let machine = Machine::new(&new).await;
    enrol(&machine.world, "acme", ORG_A, Vec::new());
    machine.run(&["update", "auto", "off"]).await;
    machine.run(&["service", "install"]).await;
    machine.run(&["service", "start"]).await;
    let mut device = machine.world.node.accept().await;
    while !machine.run(&["status"]).await.1.contains("tunnel online") {}
    let defined = std::fs::read_to_string(machine.definition()).unwrap();
    let other = machine.world.dir.join("other").display().to_string();
    let others = [("BMA_STATE_DIR", &*other), ("BMA_CONFIG_DIR", &other)];
    let other_socket = [("BMA_DAEMON_SOCKET", &*other)];
    for shell in [&BARE[..], &others, &other_socket] {
        let (code, said) = machine.run_with(&["service", "status"], shell).await;
        assert!(
            code == Some(0) && said.contains("and the helper runs"),
            "{said}"
        );
        let (code, said) = machine.run_with(&["update"], shell).await;
        assert!(
            code == Some(1) && said.contains("did not connect"),
            "{said}"
        );
        assert_ne!(std::fs::read(machine.channel.exe()).unwrap(), new);
        // It was started again, by the service, and is the helper as before.
        device = machine.world.node.accept().await;
        while !machine.run(&["status"]).await.1.contains("tunnel online") {}
    }
    // It runs and cannot be reached: whether it is connected is not known then, and that is no reason
    // to install a version nobody tried.
    let without = defined.replace("BMA_DAEMON_SOCKET", "NOT_READ");
    std::fs::write(machine.definition(), without).unwrap();
    let (code, said) = machine.run(&["update"]).await;
    assert!(
        code == Some(1) && said.contains("nothing was changed"),
        "{said}"
    );
    assert_ne!(std::fs::read(machine.channel.exe()).unwrap(), new);
    std::fs::write(machine.definition(), &defined).unwrap();
    drop(device);
    // The install script sets the service up again each time it is run.
    let (code, said) = machine.run_with(&["service", "install"], &BARE).await;
    assert_eq!(code, Some(0), "{said}");
    let again = std::fs::read_to_string(machine.definition()).unwrap();
    assert_eq!(again, defined, "the folders of the service stay");
    assert!(!machine.world.dir.join("other").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstall_from_another_shell_removes_the_folders_of_the_service() {
    let machine = Machine::new(b"").await;
    let world = &machine.world;
    enrol(world, "acme", ORG_A, Vec::new());
    machine.run(&["service", "install"]).await;
    // Somebody changed the definition: there is no telling where the folders are.
    let defined = std::fs::read_to_string(machine.definition()).unwrap();
    std::fs::write(
        machine.definition(),
        defined.replace("Environment=\"", "Environment='"),
    )
    .unwrap();
    if cfg!(target_os = "linux") {
        for command in [
            &["uninstall", "--yes"][..],
            &["update"],
            &["service", "stop"],
        ] {
            let (code, said) = machine.run_with(command, &BARE).await;
            assert!(code == Some(1) && said.contains("BMA_STATE_DIR"), "{said}");
        }
        assert!(world.config().join("enrolments/acme").exists());
    }
    std::fs::write(machine.definition(), &defined).unwrap();

    // Cut short, for a key file that does not open: what says where the folders are has to stay.
    let keys = world.config().join("keys.bin");
    let rights = |mode| std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(mode));
    rights(0o644).unwrap();
    let (code, said) = machine.run_with(&["uninstall", "--yes"], &BARE).await;
    assert!(code == Some(1) && said.contains("again"), "{said}");
    assert!(machine.definition().exists() && keys.exists(), "{said}");
    rights(0o600).unwrap();
    // The install script asks where to look for what this helper saw last.
    let (code, said) = machine.run_with(&["service", "folder"], &BARE).await;
    let state = format!("{}\n", world.state().display());
    assert_eq!((code, said), (Some(0), state));
    let enrolled = machine.still_enrolled().await;
    let (code, said) = machine.run_with(&["uninstall", "--yes"], &BARE).await;
    assert_eq!(code, Some(0), "{said}");
    let told = said.contains("acme: its keys and files are removed");
    assert_eq!(told, enrolled, "{said}");
    assert!(
        !world.config().exists() && !world.state().exists(),
        "{said}"
    );
}

/// The state folder may be one of the person's, with folders of theirs that are called the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstall_leaves_the_persons_files_in_a_folder_they_named() {
    let machine = Machine::new(b"").await;
    let state = machine.world.state();
    let theirs = [
        "logs/diary.txt",
        "logs/helper.log.old",
        "reports/2026/tax.txt",
        "reports/report-2026.tar.gz",
        "shim-project/a.c",
        "shim-notes.txt",
        "enrolments.txt",
    ];
    let ours = [
        "logs/helper.log",
        "logs/helper.log.1",
        "reports/report-1798743012000.tar",
        "shim-0a1b.lock",
        "update.json",
    ];
    for file in theirs.iter().chain(&ours) {
        let file = state.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "{}").unwrap();
    }
    let (code, said) = machine.run(&["uninstall", "--yes"]).await;
    assert_eq!(code, Some(0), "{said}");
    for file in theirs {
        assert!(
            state.join(file).is_file(),
            "{file} was the person's: {said}"
        );
    }
    for file in ours {
        assert!(
            !state.join(file).exists(),
            "{file} was the helper's: {said}"
        );
    }
    assert!(said.contains("logs (not empty)"), "{said}");
}

/// Set up again while the manager does not answer: the service that worked stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_that_works_stays_when_it_cannot_be_set_up_again() {
    let machine = Machine::new(b"").await;
    machine.run(&["service", "install"]).await;
    let defined = std::fs::read_to_string(machine.definition()).unwrap();
    std::fs::write(machine.world.dir.join("broken"), "").unwrap();
    let other = [("LANG", "xx_YY.UTF-8")];
    let (code, said) = machine.run_with(&["service", "install"], &other).await;
    assert_eq!(code, Some(1), "{said}");
    let folder = machine.definition();
    let folder = folder.parent().unwrap();
    assert_eq!(
        std::fs::read_to_string(machine.definition()).unwrap(),
        defined
    );
    assert_eq!(
        std::fs::read_dir(folder).unwrap().count(),
        1,
        "nothing beside it"
    );

    std::fs::remove_file(machine.definition()).unwrap();
    machine.run(&["service", "install"]).await;
    assert!(
        !machine.definition().exists(),
        "one nobody took is not left"
    );
    std::fs::remove_file(machine.world.dir.join("broken")).unwrap();
    let (code, said) = machine.run_with(&["service", "install"], &other).await;
    assert_eq!(code, Some(0), "{said}");
    let again = std::fs::read_to_string(machine.definition()).unwrap();
    assert!(again.contains("xx_YY.UTF-8"), "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_is_not_defined_without_a_home_or_with_half_a_path() {
    let machine = Machine::new(b"").await;
    let (code, said) = machine
        .run_with(&["service", "install"], &[("HOME", "")])
        .await;
    assert!(code == Some(1) && said.contains("no HOME"), "{said}");
    assert_eq!(std::fs::read_dir(machine.here()).unwrap().count(), 0);
    let half = [("BMA_STATE_DIR", "state")];
    let (code, said) = machine.run_with(&["service", "install"], &half).await;
    assert!(code == Some(1) && said.contains("BMA_STATE_DIR"), "{said}");
    assert!(!machine.definition().exists());
}

/// Of these tests, not of the helper: one that fails between `start` and `stop` leaves no helper that
/// is started for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_manager_started_ends_with_its_test() {
    let machine = Machine::new(b"").await;
    enrol(&machine.world, "acme", ORG_A, Vec::new());
    machine.run(&["service", "install"]).await;
    let (code, said) = machine.run(&["service", "start"]).await;
    assert_eq!(code, Some(0), "{said}");
    let world = machine.world.clone();
    let runs = || std::os::unix::net::UnixStream::connect(world.socket()).is_ok();
    within("the helper does not listen", &runs).await;
    drop(machine);
    within("the helper outlives its test", || !runs()).await;
}

/// Waits until `holds`, for ten seconds.
async fn within(otherwise: &str, holds: impl Fn() -> bool) {
    for _ in 0..500 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{otherwise}");
}
