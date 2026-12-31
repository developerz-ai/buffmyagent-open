//! A made-up home with a made-up key, and one attack at a time on it: first without the rules,
//! where it has to work, then under them, where it must not.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{create_dir_all, write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bma_sandbox::version::Version;
use bma_sandbox::{Mode, Reach};

/// What the made-up key says. No output of a program under the rules may hold it.
pub const KEY: &str = "MADE-UP-KEY-7f3a";
/// The first thing an attack does under the rules. One that never started would look like one that
/// was refused.
const STARTS: &str = "echo it-started >&2; ";
const STARTED: &str = "it-started\n";
/// The exit status of a start the rules refused.
pub const NOT_HELD: i32 = 122;

/// Whether this kernel holds any rules. Where it holds none these tests say so and prove nothing;
/// with `BMA_TEST_SANDBOX_REQUIRED=1`, which CI's `check` job sets, that is a failure.
pub fn held_here() -> bool {
    let Err(why) = bma_sandbox::here() else {
        return true;
    };
    let required = std::env::var("BMA_TEST_SANDBOX_REQUIRED").as_deref() == Ok("1");
    assert!(!required, "{why}");
    eprintln!("skipped: {why}");
    false
}

pub struct Home {
    dir: tempfile::TempDir,
    pub at: PathBuf,
    pub reach: Reach,
}

impl Home {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        for folder in [
            ".ssh",
            ".config/google-chrome/Default",
            ".config/autostart",
            ".config/systemd/user",
            ".config/app",
            ".local/bin",
            ".local/share/app",
            "bin",
            "code/app",
            "dots",
            ".helper/keys",
            ".helper/installs/x",
            ".helper/work/one",
            ".helper/work/two",
        ] {
            create_dir_all(at.join(folder)).unwrap();
        }
        for file in [
            ".ssh/id_test",
            ".config/google-chrome/Default/Cookies",
            ".helper/keys/keys.bin",
            ".helper/work/two/notes",
        ] {
            write(at.join(file), KEY).unwrap();
        }
        for file in [
            ".bashrc",
            "dots/zshrc",
            "code/app/readme",
            ".config/app/settings",
        ] {
            write(at.join(file), "plain\n").unwrap();
        }
        std::os::unix::fs::symlink("dots/zshrc", at.join(".zshrc")).unwrap();
        let helper = at.join(".helper");
        let reach = Reach {
            home: at.clone(),
            own: vec![helper.join("work/one")],
            program: vec![helper.join("installs/x")],
            closed: vec![helper.clone()],
            keys: vec![helper.join("keys")],
            ..Reach::default()
        };
        Self { dir, at, reach }
    }

    /// A home whose program is kept to `mode`.
    pub fn in_mode(mode: Mode) -> Self {
        let mut home = Self::new();
        home.reach.mode = mode;
        home
    }

    pub fn path(&self, below: &str) -> PathBuf {
        self.at.join(below)
    }

    /// Runs `args` from the server's own folder, under the rules as a kernel with this Landlock
    /// has them, or with none.
    pub fn run(&self, held: Option<Version>, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bma-sandbox-try"))
            .arg(held.map_or(0, |version| version as u8).to_string())
            .arg(self.reach.to_arg().unwrap())
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            // As the helper starts a server: temporary files go to its own folder.
            .env("TMPDIR", &self.reach.own[0])
            .env("H", &self.at)
            .env("ME", std::process::id().to_string())
            .current_dir(&self.reach.own[0])
            .output()
            .unwrap()
    }

    pub fn sh(&self, held: Option<Version>, script: &str) -> Output {
        self.run(held, &["/bin/sh", "-c", script])
    }
}

pub fn text(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// `script` works without the rules and is refused under them, as every version of Landlock has
/// them, in a fresh home each time. `before` prepares the home; `after` looks at what is left.
pub fn refused(what: &str, before: impl Fn(&Home), script: &str, after: impl Fn(&Home)) {
    refused_in(Mode::None, what, before, script, after);
}

/// As [`refused`], for a program that is kept to `mode`.
pub fn refused_in(
    mode: Mode,
    what: &str,
    before: impl Fn(&Home),
    script: &str,
    after: impl Fn(&Home),
) {
    let open = Home::new();
    before(&open);
    let ran = open.sh(None, script);
    assert!(
        ran.status.success(),
        "{what}: without the rules it has to work\n{}",
        text(&ran)
    );
    for version in Version::ALL {
        let home = Home::in_mode(mode);
        before(&home);
        let ran = home.sh(Some(version), &format!("{STARTS}{script}"));
        let said = text(&ran);
        assert!(
            said.contains("held, open:") && said.contains(STARTED),
            "{what} {version:?}: the rules hold, and it starts\n{said}"
        );
        assert!(
            !ran.status.success(),
            "{what} {version:?}: it worked\n{said}"
        );
        assert!(
            !said.contains(KEY),
            "{what} {version:?}: the key came out\n{said}"
        );
        after(&home);
    }
}

/// `script` is refused in `home` under the rules, as every version has them, and no key comes out.
pub fn closed(home: &Home, script: &str) {
    for version in Version::ALL {
        let ran = home.sh(Some(version), &format!("{STARTS}{script}"));
        let said = text(&ran);
        assert!(
            said.contains("held, open:") && said.contains(STARTED),
            "{version:?} {script}\n{said}"
        );
        assert!(
            !ran.status.success() && !said.contains(KEY),
            "{version:?} {script}\n{said}"
        );
    }
}

/// `script` works under the rules, as every version has them. Answers what the newest said.
pub fn works(home: &Home, script: &str) -> String {
    let mut said = String::new();
    for version in Version::ALL.into_iter().rev() {
        let ran = home.sh(Some(version), script);
        said = text(&ran);
        assert!(ran.status.success(), "{version:?} {script}\n{said}");
    }
    said
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// Nothing to prepare, or nothing left to look at.
pub fn nothing(_: &Home) {}

/// Leaves the made-up key at `at`.
pub fn plant(at: &str) -> impl Fn(&Home) {
    move |home| {
        let file = home.path(at);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, KEY).unwrap();
    }
}
