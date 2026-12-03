//! Fake vendor CLIs: `/bin/sh` scripts written into a fresh directory at test time.
// Test code: shared by several test files, each using a part of it.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bma_broker::SecretBytes;
use bma_resolve::op::MAJOR;
use bma_resolve::{Clock, OpRegion, OpSource, locate};
use bma_types::Code;

static DIRS: AtomicU32 = AtomicU32::new(0);

/// A fresh directory for one test: the scripts, their side files and the scratch for `HOME`.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "fake-{name}-{}-{}",
            std::process::id(),
            DIRS.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("scratch")).unwrap();
        Self(path)
    }

    pub fn scratch(&self) -> PathBuf {
        self.0.join("scratch")
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn read(&self, name: &str) -> String {
        fs::read_to_string(self.file(name)).unwrap_or_default()
    }

    /// An executable `/bin/sh` script. `$D` in `body` is this directory.
    #[cfg(unix)]
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.file(name);
        let text = format!(
            "#!/bin/sh\nD='{}'\n{body}\n",
            self.0.display().to_string().replace('\'', "")
        );
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        // Another test thread may fork while this file is open for writing, and its child holds
        // the descriptor until it execs: running the script then fails with ETXTBSY. Wait it out.
        for _ in 0..100 {
            match std::process::Command::new(&path).arg("--version").output() {
                Err(error) if error.raw_os_error() == Some(26) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break,
            }
        }
        path
    }

    /// Nothing left under the scratch directory: every `HOME` was removed.
    pub fn scratch_is_empty(&self) -> bool {
        fs::read_dir(self.scratch()).unwrap().next().is_none()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn token(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

pub fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}

/// A clock the test moves through a shared handle.
#[derive(Clone)]
pub struct TestClock(pub Rc<Cell<u64>>);

impl TestClock {
    pub fn at(now: u64) -> Self {
        Self(Rc::new(Cell::new(now)))
    }
}

impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0.get()
    }
}

/// The refusal of a read that must be refused. `SecretBytes` has no `Debug`, so no `unwrap_err`.
pub trait Refused {
    fn refused(self) -> Code;
}

impl Refused for Result<SecretBytes, Code> {
    fn refused(self) -> Code {
        match self {
            Err(code) => code,
            Ok(_) => panic!("expected a refusal"),
        }
    }
}

/// A made-up service account token naming `address` as its sign-in address: `ops_` and
/// base64url JSON, built here so no token-shaped string sits in the source.
pub fn ops_token(address: &str) -> String {
    use base64::Engine;
    let payload = format!(
        r#"{{"signInAddress":"{address}","email":"robot@example.com","deviceUuid":"not-a-device","secretKey":"not-a-key"}}"#
    );
    format!(
        "ops_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    )
}

pub fn op_token() -> String {
    ops_token("my.1password.com")
}

/// A fake `op` 2.30.0 whose `read` runs `body`. Unix only, like every fake here.
pub fn fake_op(dir: &Dir, body: &str) -> OpSource {
    let script = dir.script(
        "op",
        &format!("if [ \"$1\" = \"--version\" ]; then echo 2.30.0; exit 0; fi\n{body}"),
    );
    let cli = locate(&[script], MAJOR, &dir.scratch()).unwrap();
    OpSource::new(cli, OpRegion::Com).unwrap()
}

/// Records argv, the environment (linux), the `HOME` listing, then prints the secret.
pub const RECORDING: &str = r#"printf '%s\n' "$@" > "$D/args"
/bin/cat /proc/$$/environ > "$D/env" 2>/dev/null
/bin/ls -ld "$HOME" > "$D/home"
printf '%s' 'not-a-real-op-value'"#;
