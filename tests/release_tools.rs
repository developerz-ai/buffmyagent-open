//! What keeps a release from going out by accident or without its key.
//!
//! - No tool of `bin/` makes anything for a signed channel while `release/keys/root.pub` has no key. A
//!   helper built without it could never be updated, and an install script without it could check
//!   nothing. (The crate itself does not compile for such a channel: `crates/bma-update/src/release.rs`.)
//! - `release.yml` starts from a `v*` tag or by hand, never from a branch, a pull request or a clock.
//! - No workflow signs a release: no secret but the run's own token is named in it.
//! - What a release leaves behind for others, the attestation and the files, waits for a person: the
//!   jobs that make it are in the environment `release`.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Runs a tool of `bin/` with `keys` for the root key file: whether it passed, and what it said.
fn run(tool: &str, args: &[&str], keys: &Path) -> (bool, String) {
    let ran = Command::new(root().join("bin").join(tool))
        .args(args)
        .env("BMA_ROOT_PUB", keys)
        .output()
        .unwrap();
    let said = String::from_utf8([ran.stdout, ran.stderr].concat()).unwrap();
    (ran.status.success(), said)
}

#[test]
fn nothing_is_made_for_a_signed_channel_without_a_root_key() {
    let dir = std::env::temp_dir().join(format!("bma-release-tools-{}", std::process::id()));
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    let keys = dir.join("root.pub");
    // A comment that names the kind of key is no key.
    fs::write(&keys, "# ssh-ed25519 comes here\n").unwrap();
    let version = run("release-version", &[], &keys).1;
    let program = format!(
        "buffmyagent-{}-x86_64-unknown-linux-musl.gz",
        version.trim()
    );
    fs::write(out.join(program), "packed").unwrap();
    let folder = out.to_str().unwrap();

    for channel in ["stable", "beta"] {
        for (tool, args) in [
            ("release-build", [channel, folder]),
            ("release-manifest", [folder, channel]),
            ("release-installers", [folder, channel]),
        ] {
            let (passed, said) = run(tool, &args, &keys);
            assert!(!passed, "{tool} {channel}: {said}");
            assert!(said.contains("has no key"), "{tool} {channel}: {said}");
        }
    }
    // The same two go through for the channel nobody trusts, and for a signed one with a key.
    for (channel, file) in [
        ("unsigned", "# none\n"),
        ("stable", "ssh-ed25519 AAAAtest root\n"),
    ] {
        fs::write(&keys, file).unwrap();
        for tool in ["release-manifest", "release-installers"] {
            let (passed, said) = run(tool, &[folder, channel], &keys);
            assert!(passed, "{tool} {channel}: {said}");
        }
    }
    let script = fs::read_to_string(out.join("install.sh")).unwrap();
    assert!(
        script.contains("\nROOT_KEY='ssh-ed25519 AAAAtest'\n"),
        "the key is written in"
    );
    fs::remove_dir_all(dir).unwrap();
}

/// The lines under `on:` of a workflow, without comments.
fn starts(workflow: &str) -> Vec<&str> {
    workflow
        .lines()
        .skip_while(|line| *line != "on:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with(' ') || line.starts_with('#'))
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn a_release_starts_from_a_tag_or_by_hand() {
    let planted = "name: x\n\non:\n  # why\n  push:\n    branches: [main]\n\njobs:\n  a:\n";
    assert_eq!(starts(planted), ["push:", "branches: [main]"]);

    let release = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
    assert_eq!(
        starts(&release),
        ["push:", "tags: [\"v*\"]", "workflow_dispatch:"]
    );
    assert!(!release.contains("secrets."), "a release needs no secret");
}

/// The jobs of a workflow that may write something, each with its lines.
fn writing_jobs(workflow: &str) -> Vec<(&str, Vec<&str>)> {
    let mut jobs: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in workflow.lines().skip_while(|line| *line != "jobs:").skip(1) {
        let name = line
            .strip_prefix("  ")
            .and_then(|line| line.strip_suffix(':'));
        match name.filter(|name| !name.starts_with([' ', '#'])) {
            Some(name) => jobs.push((name, Vec::new())),
            None => {
                if let Some((_, lines)) = jobs.last_mut() {
                    lines.push(line.trim());
                }
            }
        }
    }
    jobs.retain(|(_, lines)| lines.iter().any(|line| line.ends_with(": write")));
    jobs
}

#[test]
fn what_a_release_leaves_behind_waits_for_a_person() {
    let release = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
    let jobs = writing_jobs(&release);
    let names: Vec<_> = jobs.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["attest", "publish"]);
    for (name, lines) in jobs {
        assert!(lines.contains(&"environment: release"), "{name}");
    }
}
