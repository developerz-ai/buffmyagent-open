//! A local attacker swaps directories for symlinks in a loop while writes run. Whatever each
//! write answers, nothing is ever created in the symlinks' target.
//!
//! What fd-based walking can promise: a write lands only in a directory that was, when it was
//! opened, the real one at its place in the chain. An attacker who can rename directories can
//! move that directory away afterwards (here to `*.away`), and the write follows the directory
//! it holds, not the name. It never follows a link.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bma_paths::{Flagged, PathClass};
use support::World;

/// Swaps `dir` for a link to `target` and back until told to stop, counting each swap in
/// `swaps`.
fn swapper(
    dir: PathBuf,
    target: PathBuf,
    stop: Arc<AtomicBool>,
    swaps: Arc<AtomicUsize>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let away = dir.with_extension("away");
        while !stop.load(Ordering::Relaxed) {
            if fs::rename(&dir, &away).is_ok() {
                let _ = symlink(&target, &dir);
                swaps.fetch_add(1, Ordering::Relaxed);
                let _ = fs::remove_file(&dir);
                let _ = fs::rename(&away, &dir);
            }
        }
    })
}

fn race(level: &Path, world: &World) {
    let skills = world.open(PathClass::Skills);
    skills
        .write("s/SKILL.md", b"seed\n", Flagged::Write)
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let attacker = swapper(
        level.to_path_buf(),
        world.outside.clone(),
        Arc::clone(&stop),
        Arc::clone(&swaps),
    );
    let mut answers = (0, 0);
    // 200 rounds at least, and on until the attacker has swapped (a slow runner may not have
    // scheduled its thread yet), bounded.
    let bound = Instant::now() + Duration::from_secs(60);
    let mut round = 0;
    while round < 200 || (swaps.load(Ordering::Relaxed) == 0 && Instant::now() < bound) {
        let rel = format!("s/f{}.md", round % 50);
        match skills.write(&rel, b"payload\n", Flagged::Write) {
            Ok(_) => answers.0 += 1,
            Err(_) => answers.1 += 1,
        }
        let _ = skills.remove(format!("s/f{}.md", (round + 25) % 50));
        let _ = skills.list();
        round += 1;
    }
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();
    assert!(
        swaps.load(Ordering::Relaxed) > 0,
        "the attacker never swapped"
    );
    assert_eq!(answers.0 + answers.1, round);
    // The target of every link is exactly as it was.
    assert_eq!(support::files_under(&world.outside), ["keep.txt"]);
    assert_eq!(
        fs::read(world.outside.join("keep.txt")).unwrap(),
        b"outside, untouched\n"
    );
    let names: Vec<_> = fs::read_dir(&world.outside)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["keep.txt"]);
    // Nothing was created beside the base either.
    let mut top: Vec<_> = fs::read_dir(world.dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    top.sort();
    assert_eq!(top, ["home", "outside"]);
}

#[test]
fn swapping_dot_claude_while_writing_never_writes_through_the_link() {
    let world = World::new();
    race(&world.claude(), &world);
}

#[test]
fn swapping_skills_while_writing_never_writes_through_the_link() {
    let world = World::new();
    race(&world.claude().join("skills"), &world);
}

#[test]
fn swapping_a_skill_dir_while_writing_never_writes_through_the_link() {
    let world = World::new();
    fs::create_dir_all(world.claude().join("skills/s")).unwrap();
    race(&world.claude().join("skills/s"), &world);
}
