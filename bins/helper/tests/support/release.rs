//! A release channel for the real helper: signed files on a server of this machine, and a new version
//! that is a shell script. What a version does when it is tried is the test's to say.

#![allow(dead_code)] // Two test files use a part each.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::process::Command;

use crate::support::pki::{Handler, serve};
use crate::support::{Helper, World};

#[path = "../../../../crates/bma-update/tests/support/signed.rs"]
pub mod signed;

use signed::{Spec, gzip, line};

/// The version that is offered. The installed one is this repository's own.
pub const NEW: &str = "999.0.0";

/// The channel, and the folder the helper is installed in.
pub struct Channel {
    root: String,
    base: String,
    pub bin: PathBuf,
}

/// A program that says it is [`NEW`], with shell code for each of the three things it is asked.
pub fn version(says: &str, tests: &str, trial: &str) -> Vec<u8> {
    format!(
        "#!/bin/sh\ncase \"$*\" in\n  version) {says} ;;\n  \
         'self-test --without-daemon') {tests} ;;\n  'run --trial') {trial} ;;\nesac\n"
    )
    .into_bytes()
}

/// What a sound new version answers to `version`.
pub fn says() -> String {
    format!("echo 'buffmyagent {NEW}'")
}

/// The folders of a test stay, to be read after a failure. The programs in this one are large.
impl Drop for Channel {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.bin);
    }
}

impl Channel {
    /// Publishes `program` and installs this repository's helper beside `world`.
    pub async fn publish(world: &World, program: &[u8]) -> Self {
        let mut spec = Spec::new();
        spec.version = NEW.to_owned();
        spec.packed = gzip(program);
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let served = Arc::clone(&files);
        let handler: Handler =
            Arc::new(
                move |request| match served.lock().unwrap().get(&request.target) {
                    Some(body) => (200, Vec::new(), body.clone()),
                    None => (404, Vec::new(), Vec::new()),
                },
            );
        let addr = serve(world.pki.server("127.0.0.1"), handler).await;
        spec.url = format!("https://{addr}/program.gz");
        let made = spec.files();
        files.lock().unwrap().extend([
            ("/stable/keys.json".to_owned(), made.keys.to_vec()),
            ("/stable/keys.json.sig".to_owned(), made.keys_sig.to_vec()),
            ("/stable/manifest.json".to_owned(), made.manifest.to_vec()),
            (
                "/stable/manifest.json.sig".to_owned(),
                made.manifest_sig.to_vec(),
            ),
            ("/program.gz".to_owned(), spec.packed.clone()),
        ]);
        // Where the install script puts it.
        let bin = world.dir.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_buffmyagent"), bin.join("buffmyagent")).unwrap();
        Self {
            root: line(&spec.root),
            base: format!("https://{addr}/stable"),
            bin,
        }
    }

    /// The installed program.
    pub fn exe(&self) -> PathBuf {
        self.bin.join("buffmyagent")
    }

    /// Starts the installed helper as its service does.
    pub fn start(&self, world: &World) -> Helper {
        world.spawn(self.command(world, &["run", "--service"]))
    }

    /// The installed helper with `args`. A new version has a second to connect.
    pub fn command(&self, world: &World, args: &[&str]) -> Command {
        let mut command = world.command(&self.exe(), args);
        command
            .env("BMA_TEST_UPDATE_ROOT", &self.root)
            .env("BMA_TEST_UPDATE_BASE", &self.base)
            .env("BMA_TEST_UPDATE_CONNECT_MS", "1000")
            .env("PATH", "/usr/bin:/bin");
        command
    }

    /// The file names in the folder of the program.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.bin)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}
