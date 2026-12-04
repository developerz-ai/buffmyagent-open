//! A scratch world for containment tests: a base directory, a sentinel directory beside it that
//! a symlink may point at, and a snapshot of everything outside the two contained directories.
//!
//! The snapshot walks with `symlink_metadata` and never follows a link, so a planted symlink is
//! recorded as a link and its target is recorded where it really is.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use bma_paths::{ContainedRoot, Flagged, PathClass, Refusal, rule_of};
use bma_types::Code;

/// A file or a link, as the snapshot saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Dir,
    File(Vec<u8>),
    Link(PathBuf),
    Other,
}

pub struct World {
    pub dir: tempfile::TempDir,
    /// The base directory: the home of the test.
    pub base: PathBuf,
    /// A directory outside the base that symlinks point at, holding `keep.txt`.
    pub outside: PathBuf,
}

impl World {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("home");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"outside, untouched\n").unwrap();
        // A settings file already in place, as on a real machine: it must never change.
        fs::create_dir_all(base.join(".claude")).unwrap();
        fs::write(base.join(".claude/settings.json"), b"{}\n").unwrap();
        Self { dir, base, outside }
    }

    pub fn open(&self, class: PathClass) -> ContainedRoot {
        ContainedRoot::open(&self.base, class).unwrap()
    }

    pub fn claude(&self) -> PathBuf {
        self.base.join(".claude")
    }

    /// Everything under the scratch directory except inside `.claude/skills` and
    /// `.claude/agents` (the two directories themselves are recorded).
    pub fn outside_snapshot(&self) -> BTreeMap<PathBuf, Entry> {
        let mut found = BTreeMap::new();
        let allowed = [self.claude().join("skills"), self.claude().join("agents")];
        walk(self.dir.path(), &allowed, &mut found);
        found
    }
}

fn walk(dir: &Path, allowed: &[PathBuf], found: &mut BTreeMap<PathBuf, Entry>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let kind = if meta.file_type().is_symlink() {
            Entry::Link(fs::read_link(&path).unwrap())
        } else if meta.is_dir() {
            Entry::Dir
        } else if meta.is_file() {
            Entry::File(fs::read(&path).unwrap())
        } else {
            Entry::Other
        };
        let descend = kind == Entry::Dir && !allowed.contains(&path);
        found.insert(path.clone(), kind);
        if descend {
            walk(&path, allowed, found);
        }
    }
}

/// The rule of an `X_HELPER_PATH_REFUSED`, failing on any other code.
pub fn rule(refusal: &Refusal) -> String {
    assert_eq!(refusal.code, Code::HelperPathRefused, "{refusal:?}");
    rule_of(refusal).unwrap().to_owned()
}

/// Writes and expects a refusal naming `want`, with nothing changed outside.
pub fn refuse_write(world: &World, root: &ContainedRoot, rel: &str, want: &str) {
    let before = world.outside_snapshot();
    let refusal = root
        .write(rel, b"# hostile\n", Flagged::Write)
        .expect_err(rel);
    assert_eq!(rule(&refusal), want, "{rel:?}");
    // A refused input is never echoed back.
    assert_eq!(refusal.cause, None, "{rel:?}");
    assert!(
        refusal.meta.iter().all(|(_, value)| value != rel),
        "{rel:?}"
    );
    assert_eq!(world.outside_snapshot(), before, "{rel:?} touched outside");
}

/// Every regular file under `dir`, relative, `/`-separated, without following links.
pub fn files_under(dir: &Path) -> Vec<String> {
    let mut found = BTreeMap::new();
    if dir.is_dir() {
        walk(dir, &[], &mut found);
    }
    found
        .into_iter()
        .filter(|(_, entry)| matches!(entry, Entry::File(_)))
        .map(|(path, _)| {
            path.strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect()
}
