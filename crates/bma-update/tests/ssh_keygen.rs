//! The signature format is OpenSSH's own: what `ssh-keygen` signs is verified here, and what the
//! tests sign is verified by `ssh-keygen`. Both programs that check a release, this crate and the
//! install script, so check the same thing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use std::fs::{self, File};
use std::process::{Command, Stdio};

use bma_update::sshsig::{public_key, verifies};
use bma_update::verify::MANIFEST;
use support::{key, line, sign};

#[test]
fn ssh_keygen_and_this_crate_read_each_others_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    fs::write(at("file"), b"one release\n").unwrap();
    let run = |args: &[&str], input: Stdio| {
        let out = Command::new("ssh-keygen")
            .args(args)
            .current_dir(dir.path())
            .stdin(input)
            .output()
            .expect("ssh-keygen is on Linux and macOS");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let made = run(
        &["-q", "-t", "ed25519", "-N", "", "-f", "key"],
        Stdio::null(),
    );
    assert!(made.0, "{}", made.1);
    let signed = run(
        &["-Y", "sign", "-f", "key", "-n", MANIFEST, "file"],
        Stdio::null(),
    );
    assert!(signed.0, "{}", signed.1);
    let public = public_key(&fs::read_to_string(at("key.pub")).unwrap()).unwrap();
    let signature = fs::read(at("file.sig")).unwrap();
    assert!(verifies(&public, MANIFEST, b"one release\n", &signature));
    assert!(!verifies(&public, MANIFEST, b"one Release\n", &signature));

    let ours = key();
    fs::write(at("ours.sig"), sign(&ours, MANIFEST, b"one release\n")).unwrap();
    fs::write(at("allowed"), format!("release {}\n", line(&ours))).unwrap();
    let verify = [
        "-Y", "verify", "-f", "allowed", "-I", "release", "-n", MANIFEST, "-s", "ours.sig",
    ];
    let read = run(&verify, File::open(at("file")).unwrap().into());
    assert!(read.0, "{}", read.1);
}
