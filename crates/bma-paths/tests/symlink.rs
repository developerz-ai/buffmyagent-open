//! A local attacker swaps a directory or a file for a symlink between two writes, at every
//! level. Each later call is refused, the link's target is untouched, and nothing appears
//! outside the two contained directories.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use bma_paths::{ContainedRoot, Flagged, PathClass};
use support::{World, rule};

const FILE: &str = "my-skill/SKILL.md";

/// Replaces the directory at `path` with a symlink to `target`.
fn swap_for_link(path: &Path, target: &Path) {
    fs::remove_dir_all(path).unwrap();
    symlink(target, path).unwrap();
}

/// Writes once, lets `swap` act, then expects every call to be refused with `want` and the
/// world outside unchanged.
fn refused_after_swap(swap: impl FnOnce(&World), want: &str) {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    assert!(
        skills
            .write(FILE, b"# one\n", Flagged::Write)
            .unwrap()
            .written
    );
    swap(&world);
    let before = world.outside_snapshot();
    let refusal = skills.write(FILE, b"# two\n", Flagged::Write).unwrap_err();
    assert_eq!(rule(&refusal), want);
    let refusal = skills
        .write("my-skill/extra.md", b"# three\n", Flagged::Write)
        .unwrap_err();
    assert_eq!(rule(&refusal), want);
    assert!(skills.remove(FILE).is_err());
    assert!(skills.remove("my-skill").is_err());
    assert!(skills.list().is_err());
    assert_eq!(world.outside_snapshot(), before);
    assert_eq!(support::files_under(&world.outside), ["keep.txt"]);
    assert_eq!(
        fs::read(world.outside.join("keep.txt")).unwrap(),
        b"outside, untouched\n"
    );
}

#[test]
fn a_claude_dir_swapped_for_a_symlink_is_refused() {
    refused_after_swap(|w| swap_for_link(&w.claude(), &w.outside), "symlink");
}

#[test]
fn a_skills_dir_swapped_for_a_symlink_is_refused() {
    refused_after_swap(
        |w| swap_for_link(&w.claude().join("skills"), &w.outside),
        "symlink",
    );
}

#[test]
fn a_skill_dir_swapped_for_a_symlink_is_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills.write(FILE, b"# one\n", Flagged::Write).unwrap();
    swap_for_link(&world.claude().join("skills/my-skill"), &world.outside);
    let before = world.outside_snapshot();
    for rel in [FILE, "my-skill/keep.txt", "my-skill/new.md"] {
        let refusal = skills.write(rel, b"# two\n", Flagged::Write).unwrap_err();
        assert_eq!(rule(&refusal), "symlink", "{rel}");
    }
    // A removal of the file under the link is refused; the link itself is removed as an entry.
    assert_eq!(
        rule(&skills.remove("my-skill/keep.txt").unwrap_err()),
        "symlink"
    );
    assert_eq!(skills.list().unwrap(), [""; 0]);
    assert_eq!(world.outside_snapshot(), before);
    assert!(skills.remove("my-skill").unwrap());
    assert_eq!(support::files_under(&world.outside), ["keep.txt"]);
    assert!(world.outside.join("keep.txt").exists());
}

#[test]
fn a_nested_dir_swapped_for_a_symlink_is_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills
        .write("my-skill/scripts/a.py", b"pass\n", Flagged::Write)
        .unwrap();
    swap_for_link(
        &world.claude().join("skills/my-skill/scripts"),
        &world.outside,
    );
    let before = world.outside_snapshot();
    let refusal = skills
        .write("my-skill/scripts/b.py", b"pass\n", Flagged::Write)
        .unwrap_err();
    assert_eq!(rule(&refusal), "symlink");
    assert_eq!(world.outside_snapshot(), before);
}

#[test]
fn a_file_swapped_for_a_symlink_is_refused_not_written_through() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills.write(FILE, b"# one\n", Flagged::Write).unwrap();
    let path = world.claude().join("skills").join(FILE);
    fs::remove_file(&path).unwrap();
    symlink(world.outside.join("keep.txt"), &path).unwrap();
    let before = world.outside_snapshot();
    let refusal = skills.write(FILE, b"# two\n", Flagged::Write).unwrap_err();
    assert_eq!(rule(&refusal), "symlink");
    assert_eq!(world.outside_snapshot(), before);
    // A link to the settings file is refused the same way.
    let agents = world.open(PathClass::Agents);
    symlink(
        world.claude().join("settings.json"),
        world.claude().join("agents/reviewer.md"),
    )
    .unwrap();
    let refusal = agents
        .write("reviewer.md", b"{}", Flagged::Write)
        .unwrap_err();
    assert_eq!(rule(&refusal), "symlink");
    assert_eq!(
        fs::read(world.claude().join("settings.json")).unwrap(),
        b"{}\n"
    );
    // Removing the link removes the link, never its target.
    assert!(skills.remove(FILE).unwrap());
    assert_eq!(
        fs::read(world.outside.join("keep.txt")).unwrap(),
        b"outside, untouched\n"
    );
}

#[test]
fn a_symlink_planted_before_open_is_refused_at_open() {
    for level in [".claude", ".claude/skills"] {
        let world = World::new();
        if level == ".claude" {
            fs::remove_dir_all(world.claude()).unwrap();
        }
        symlink(&world.outside, world.base.join(level)).unwrap();
        let before = world.outside_snapshot();
        let refusal = ContainedRoot::open(&world.base, PathClass::Skills).unwrap_err();
        assert_eq!(rule(&refusal), "symlink", "{level}");
        assert_eq!(world.outside_snapshot(), before);
    }
    // A dangling link is refused too: mkdirat does not create its target.
    let world = World::new();
    symlink(
        world.dir.path().join("nowhere"),
        world.claude().join("agents"),
    )
    .unwrap();
    let refusal = ContainedRoot::open(&world.base, PathClass::Agents).unwrap_err();
    assert_eq!(rule(&refusal), "symlink");
    assert!(!world.dir.path().join("nowhere").exists());
}

#[test]
fn a_base_that_is_a_symlink_is_refused() {
    let world = World::new();
    let link = world.dir.path().join("home-link");
    symlink(&world.base, &link).unwrap();
    let refusal = ContainedRoot::open(&link, PathClass::Skills).unwrap_err();
    assert_eq!(rule(&refusal), "symlink");
    let refusal =
        ContainedRoot::open(&world.outside.join("keep.txt"), PathClass::Skills).unwrap_err();
    assert_eq!(rule(&refusal), "not_directory");
}

#[test]
fn a_file_where_a_directory_belongs_is_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    fs::write(world.claude().join("skills/my-skill"), b"a file").unwrap();
    let refusal = skills.write(FILE, b"x", Flagged::Write).unwrap_err();
    assert_eq!(rule(&refusal), "not_directory");
}

#[test]
fn a_hard_link_to_a_file_outside_keeps_its_bytes() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills
        .write("my-skill/other.md", b"# o\n", Flagged::Write)
        .unwrap();
    let inside = world.claude().join("skills").join(FILE);
    fs::hard_link(world.outside.join("keep.txt"), &inside).unwrap();
    let before = world.outside_snapshot();
    skills.write(FILE, b"# replaced\n", Flagged::Write).unwrap();
    assert_eq!(fs::read(&inside).unwrap(), b"# replaced\n");
    assert_eq!(world.outside_snapshot(), before);
    // Removing it unlinks the name inside only.
    fs::hard_link(
        world.outside.join("keep.txt"),
        world.claude().join("skills/my-skill/h.md"),
    )
    .unwrap();
    assert!(skills.remove("my-skill").unwrap());
    assert_eq!(world.outside_snapshot(), before);
}

#[test]
fn a_fifo_or_directory_where_a_file_belongs_is_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills
        .write("my-skill/a.md", b"a\n", Flagged::Write)
        .unwrap();
    let dir = world.claude().join("skills/my-skill");
    let made = std::process::Command::new("mkfifo")
        .arg(dir.join("fifo.md"))
        .status()
        .unwrap();
    assert!(made.success());
    fs::create_dir(world.claude().join("skills/my-skill/dir.md")).unwrap();
    for rel in ["my-skill/fifo.md", "my-skill/dir.md"] {
        let refusal = skills.write(rel, b"x", Flagged::Write).unwrap_err();
        assert_eq!(rule(&refusal), "not_regular_file", "{rel}");
    }
    // Neither is listed as a file.
    assert_eq!(skills.list().unwrap(), ["my-skill/a.md"]);
}

#[test]
fn planted_temp_names_are_never_written_through() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    skills
        .write("my-skill/a.md", b"a\n", Flagged::Write)
        .unwrap();
    let dir = world.claude().join("skills/my-skill");
    for index in 0..64 {
        symlink(
            world.outside.join("keep.txt"),
            dir.join(format!(".bma-tmp-{index:016x}")),
        )
        .unwrap();
    }
    let before = world.outside_snapshot();
    for _ in 0..32 {
        skills
            .write("my-skill/a.md", b"b\n", Flagged::Write)
            .unwrap();
    }
    assert_eq!(world.outside_snapshot(), before);
    // No temp file of ours is left behind: only the planted links remain hidden.
    let hidden = fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')
        })
        .count();
    assert_eq!(hidden, 64);
}
