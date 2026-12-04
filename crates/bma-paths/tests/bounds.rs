//! What a crash, a removal or many writes at once leave behind stays bounded: stale temp files
//! never count and are cleared, empty directories count, all skills together hold at most
//! [`MAX_TOTAL_FILES`] files, and concurrent writes never pass a cap.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::fs;
use std::sync::Arc;

use bma_paths::{Flagged, MAX_FILES, MAX_TOTAL_FILES, PathClass};
use support::{World, refuse_write};

fn plant(world: &World, rel: &str) {
    let path = world.claude().join("skills").join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"x\n").unwrap();
}

#[test]
fn stale_temp_files_do_not_count_and_are_cleared() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for index in 0..MAX_FILES - 1 {
        plant(&world, &format!("big/x{index}.md"));
    }
    for stale in 0..5 {
        plant(&world, &format!("big/.bma-tmp-{stale:016x}"));
    }
    skills.write("big/last.md", b"x\n", Flagged::Write).unwrap();
    let left: Vec<_> = fs::read_dir(world.claude().join("skills/big"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with(".bma-tmp-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn empty_directories_count_toward_the_skill_cap() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for index in 0..MAX_FILES {
        fs::create_dir_all(world.claude().join(format!("skills/e/d{index}"))).unwrap();
    }
    refuse_write(&world, &skills, "e/fresh/x.md", "file_count");
    // A file in a directory that is there makes no new directory.
    skills.write("e/d0/x.md", b"x\n", Flagged::Write).unwrap();
}

#[test]
fn all_skills_together_are_capped() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for index in 0..MAX_TOTAL_FILES {
        plant(&world, &format!("s{}/x{index}.md", index / 100));
    }
    refuse_write(&world, &skills, "another/x.md", "file_count");
    refuse_write(&world, &skills, "s0/new.md", "file_count");
    // Replacing a file is not a new one.
    skills.write("s0/x0.md", b"y\n", Flagged::Write).unwrap();
}

#[test]
fn concurrent_writes_never_pass_the_cap() {
    let world = World::new();
    for index in 0..MAX_FILES - 10 {
        plant(&world, &format!("busy/x{index}.md"));
    }
    let root = Arc::new(world.open(PathClass::Skills));
    let threads: Vec<_> = (0..40)
        .map(|n| {
            let root = Arc::clone(&root);
            std::thread::spawn(move || {
                root.write(format!("busy/new{n}.md"), b"n\n", Flagged::Write)
                    .is_ok()
            })
        })
        .collect();
    let written = threads
        .into_iter()
        .map(|t| t.join().unwrap())
        .filter(|ok| *ok)
        .count();
    assert_eq!(written, 10);
    assert_eq!(
        fs::read_dir(world.claude().join("skills/busy"))
            .unwrap()
            .count(),
        MAX_FILES
    );
}
