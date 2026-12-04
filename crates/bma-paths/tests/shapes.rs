//! What each class allows lands where it belongs; removal takes the same rules as a write.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_paths::{Flagged, PathClass};
use support::{World, refuse_write, rule};

#[test]
fn shapes_hold_per_class() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "SKILL.md",
        "Upper/SKILL.md",
        "-lead/SKILL.md",
        "a_b/SKILL.md",
    ] {
        refuse_write(&world, &skills, rel, "shape");
    }
    let agents = world.open(PathClass::Agents);
    for rel in [
        "reviewer",
        "reviewer.txt",
        "Reviewer.md",
        "reviewer.MD",
        "a/b.md",
    ] {
        refuse_write(&world, &agents, rel, "shape");
    }
    for rel in ["agents/reviewer.md", "skills/reviewer.md"] {
        refuse_write(&world, &agents, rel, "shape");
    }
    // What each class does allow lands where it belongs.
    skills
        .write("my-skill/SKILL.md", b"# s\n", Flagged::Write)
        .unwrap();
    skills
        .write("my-skill/scripts/run.py", b"pass\n", Flagged::Write)
        .unwrap();
    agents
        .write("reviewer.md", b"# r\n", Flagged::Write)
        .unwrap();
    assert_eq!(
        support::files_under(&world.claude().join("skills")),
        ["my-skill/SKILL.md", "my-skill/scripts/run.py"]
    );
    assert_eq!(
        support::files_under(&world.claude().join("agents")),
        ["reviewer.md"]
    );
    assert_eq!(
        skills.list().unwrap(),
        ["my-skill/SKILL.md", "my-skill/scripts/run.py"]
    );
    assert_eq!(agents.list().unwrap(), ["reviewer.md"]);
}

#[test]
fn remove_takes_the_same_rules() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for (rel, want) in [
        ("..", "dot_dot"),
        ("../settings.json", "dot_dot"),
        ("/etc/x", "absolute"),
        ("a/hooks", "refused_dir"),
        ("", "empty"),
    ] {
        let before = world.outside_snapshot();
        assert_eq!(rule(&skills.remove(rel).unwrap_err()), want, "{rel:?}");
        assert_eq!(world.outside_snapshot(), before);
    }
    let run = world.open(PathClass::RunContext);
    assert_eq!(
        rule(&run.remove("settings.json").unwrap_err()),
        "refused_file"
    );
    assert!(world.claude().join("settings.json").exists());
}
