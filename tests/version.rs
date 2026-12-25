//! One version for the whole repository, in one place: `[workspace.package]` in `Cargo.toml`.
//!
//! - Every crate takes it (`version.workspace = true`). A helper tells the app the version of the
//!   crate that builds its `hello`, so a crate with a version of its own would tell another one.
//! - No dependency on a crate of this workspace repeats it: a path is enough.
//! - A release tag names it. `bin/release-version <tag>` refuses any other, and every workflow
//!   that a release tag starts asks it first.
//!
//! Each rule is tested on a planted case before it is run on the workspace.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn read(file: &str) -> String {
    fs::read_to_string(root().join(file)).unwrap()
}

/// The lines of one table of a manifest, without its header.
fn table<'a>(manifest: &'a str, name: &str) -> Vec<&'a str> {
    manifest
        .lines()
        .skip_while(|line| *line != format!("[{name}]"))
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .collect()
}

/// Whether a crate takes its version from the workspace, and names none itself.
fn takes_the_version(manifest: &str) -> bool {
    let named: Vec<&str> = table(manifest, "package")
        .into_iter()
        .filter(|line| line.starts_with("version"))
        .collect();
    named == ["version.workspace = true"]
}

/// The dependencies on a crate of this repository that repeat its version.
fn repeated(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .filter(|line| line.contains("path = ") && line.contains("version = "))
        .collect()
}

/// Whether a workflow that a release tag starts has its tag checked.
fn checks_its_tag(workflow: &str) -> bool {
    workflow.lines().any(|line| {
        let step = line.trim_start().trim_start_matches("- ");
        step.trim_start_matches("run: ") == "bin/release-version \"$REF_NAME\""
    })
}

/// Whether a workflow runs on a pushed tag.
fn runs_on_a_tag(workflow: &str) -> bool {
    workflow
        .lines()
        .any(|line| line.trim_start().starts_with("tags: ["))
}

fn members() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = ["crates", "bins"]
        .iter()
        .flat_map(|dir| fs::read_dir(root().join(dir)).unwrap())
        .map(|entry| entry.unwrap().path().join("Cargo.toml"))
        .filter(|manifest| manifest.is_file())
        .collect();
    found.sort();
    found
}

#[test]
fn a_planted_second_version_is_found() {
    let own = "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\n";
    let none = "[package]\nname = \"a\"\n\n[dependencies]\nversion.workspace = true\n";
    let taken = "[package]\nname = \"a\"\nversion.workspace = true\n\n[dependencies]\n";
    assert!(!takes_the_version(own));
    assert!(!takes_the_version(none));
    assert!(takes_the_version(taken));

    let plain = "a = { path = \"crates/a\" }\nserde = { version = \"~1.0\" }\n";
    let twice = "a = { path = \"crates/a\", version = \"0.1.0\" }\n";
    assert_eq!(repeated(plain), Vec::<&str>::new());
    assert_eq!(repeated(twice).len(), 1);
}

#[test]
fn one_place_names_the_version() {
    let cargo = read("Cargo.toml");
    let named = table(&cargo, "workspace.package")
        .into_iter()
        .filter(|line| line.starts_with("version = "))
        .count();
    assert_eq!(named, 1);
    assert_eq!(repeated(&cargo), Vec::<&str>::new());

    let members = members();
    assert!(members.len() > 20, "{} members", members.len());
    for manifest in members {
        let text = fs::read_to_string(&manifest).unwrap();
        assert!(takes_the_version(&text), "{}", manifest.display());
        assert_eq!(
            repeated(&text),
            Vec::<&str>::new(),
            "{}",
            manifest.display()
        );
    }
}

#[test]
fn a_planted_unchecked_tag_is_found() {
    let checked =
        "on:\n  push:\n    tags: [\"v*\"]\n      - run: bin/release-version \"$REF_NAME\"\n";
    let unchecked = "on:\n  push:\n    tags: [\"v*\"]\n      # bin/release-version \"$REF_NAME\"\n";
    assert!(runs_on_a_tag(checked) && checks_its_tag(checked));
    assert!(runs_on_a_tag(unchecked) && !checks_its_tag(unchecked));
    assert!(!runs_on_a_tag("on:\n  push:\n    branches: [main]\n"));
}

#[test]
fn every_workflow_a_release_tag_starts_checks_it() {
    let mut started = Vec::new();
    for entry in fs::read_dir(root().join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        if runs_on_a_tag(&text) {
            assert!(checks_its_tag(&text), "{}", path.display());
            started.push(path);
        }
    }
    assert_eq!(started.len(), 2, "{started:?}");
}

/// The script itself, on tags that name another version and on the two that name this one.
#[cfg(unix)]
#[test]
fn a_tag_that_names_another_version_is_refused() {
    let run = |tag: &str| {
        let output = std::process::Command::new("bash")
            .arg(root().join("bin/release-version"))
            .args((!tag.is_empty()).then_some(tag))
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let (code, version) = run("");
    let version = version.trim_end();
    assert_eq!(code, Some(0));
    let named = format!("version = \"{version}\"");
    assert!(table(&read("Cargo.toml"), "workspace.package").contains(&named.as_str()));

    for right in [format!("v{version}"), format!("sidecar-v{version}")] {
        assert_eq!(run(&right).0, Some(0), "{right}");
    }
    for wrong in [
        "v0.0.1".to_owned(),
        "sidecar-v0.0.1".to_owned(),
        version.to_owned(),
        format!("v{version}0"),
        format!("v{version}-rc.1"),
        format!("other-v{version}"),
        format!("v{}", version.replace('.', "x")),
    ] {
        assert_eq!(run(&wrong).0, Some(1), "{wrong}");
    }
}
