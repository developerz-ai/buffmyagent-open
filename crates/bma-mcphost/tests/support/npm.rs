//! An npm package fixture (`example-server@1.0.0`, its binary the fake server, an install script
//! that writes a marker) and the fake `npm` and `node` that serve it, in a world's `fakebin`. The
//! marker lies in the private home of the install, the one place such a script may write.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use super::World;
use super::fake;

pub struct NpmFixture {
    pub fix: PathBuf,
    pub log: PathBuf,
    cache: PathBuf,
    pub integrity: String,
}

/// A visible folder of the home: what runs under the rules, and in no mode, can leave something there.
pub fn marks(world: &World) -> PathBuf {
    let marks = world.dir.path().join("home/marks");
    std::fs::create_dir_all(&marks).unwrap();
    marks
}

/// A tool that waits.
pub struct Paused {
    reached: PathBuf,
    go: PathBuf,
}

impl Paused {
    /// It goes on once this file is there.
    pub fn go(&self) -> &Path {
        &self.go
    }

    /// Does `meanwhile` once it waits, and lets it go on.
    pub async fn during<T>(&self, meanwhile: impl Future<Output = T>) -> T {
        let reached = || self.reached.exists();
        assert!(super::procs::until(Duration::from_secs(20), reached).await);
        let done = meanwhile.await;
        std::fs::write(&self.go, "").unwrap();
        done
    }
}

/// Has the fake `tool` wait where its arguments fit `when`, a pattern of the shell.
pub fn pausing(world: &World, tool: &str, when: &str) -> Paused {
    let at = |name: &str| marks(world).join(name);
    let paused = Paused {
        reached: at("reached"),
        go: at("go"),
    };
    let tool = world.fakebin.join(tool);
    let waits = format!(
        "#!/bin/sh\ncase \"$*\" in {when}) echo > '{}'; \
         while [ ! -e '{}' ]; do sleep 0.02; done ;; esac\n",
        paused.reached.display(),
        paused.go.display()
    );
    let text = std::fs::read_to_string(&tool).unwrap();
    fake::script(&tool, &text.replacen("#!/bin/sh\n", &waits, 1));
    paused
}

impl NpmFixture {
    pub fn new(world: &World) -> Self {
        let fix = world.dir.path().join("fixture");
        let package = fix.join("package");
        std::fs::create_dir_all(&package).unwrap();
        let manifest = json!({
            "name": "example-server",
            "version": "1.0.0",
            "bin": { "example-server": "server.sh" },
            "scripts": { "install": "sh install.sh" },
        });
        std::fs::write(package.join("package.json"), manifest.to_string()).unwrap();
        std::fs::write(package.join("server.sh"), fake::SERVER).unwrap();
        std::fs::write(
            package.join("install.sh"),
            "#!/bin/sh\necho ran > \"$HOME/install-script\"\n",
        )
        .unwrap();
        let log = world.dir.path().join("npm.log");
        let npm = fake::NPM
            .replace("@LOG@", log.to_str().unwrap())
            .replace("@FIX@", fix.to_str().unwrap());
        fake::script(&world.fakebin.join("npm"), &npm);
        fake::script(&world.fakebin.join("node"), fake::NODE);
        let mut fixture = Self {
            fix,
            log,
            cache: world.scope.dirs.state.join("cache/mcp"),
            integrity: String::new(),
        };
        fixture.pack();
        fixture
    }

    /// Packs `package/` again and records its integrity for the fake lock.
    pub fn pack(&mut self) {
        let status = Command::new("tar")
            .args(["czf", "pkg.tgz", "package"])
            .current_dir(&self.fix)
            .status()
            .unwrap();
        assert!(status.success());
        let tgz = std::fs::read(self.fix.join("pkg.tgz")).unwrap();
        self.integrity = format!("sha512-{}", STANDARD.encode(Sha512::digest(&tgz)));
        std::fs::write(self.fix.join("integrity"), &self.integrity).unwrap();
    }

    /// The registry serves other bytes under the same version.
    pub fn republish_changed(&mut self) {
        std::fs::write(self.fix.join("package/extra.txt"), "changed under us").unwrap();
        self.pack();
    }

    /// The `server` object of a frame for this package.
    pub fn server(&self, install_scripts: bool) -> Value {
        json!({
            "runner": "npx",
            "package": "example-server",
            "version": "1.0.0",
            "integrity": self.integrity,
            "args": ["normal"],
            "install_scripts": install_scripts,
        })
    }

    /// Every argv the fake `npm` was run with, one line each.
    pub fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// What the install script left, once it ran.
    pub fn marker(&self) -> Option<String> {
        let installs = std::fs::read_dir(&self.cache).ok()?.flatten();
        let left = |at: PathBuf| std::fs::read_to_string(at.join(".home/install-script")).ok();
        installs.filter_map(|install| left(install.path())).next()
    }

    /// Has the package's install script do `script`, under the same version.
    pub fn installs_with(&mut self, script: &str) {
        std::fs::write(self.fix.join("package/install.sh"), script).unwrap();
        self.pack();
    }
}
