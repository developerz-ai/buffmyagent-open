//! A hostile control plane chooses every relative path. Each escape is refused with its rule
//! named, and nothing outside `.claude/skills` and `.claude/agents` is created or changed.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_paths::{Flagged, PathClass};
use support::{World, refuse_write, rule};

/// The spec's rows: each refused, each naming its rule, nothing created outside.
#[test]
fn the_spec_escapes_are_refused_by_name() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for (rel, want) in [
        ("../x", "dot_dot"),
        ("/etc/x", "absolute"),
        ("a/../../x", "dot_dot"),
        ("CON", "device_name"),
        ("skills/x/../../settings.json", "dot_dot"),
        (".mcp.json", "refused_file"),
        ("CLAUDE.md", "refused_file"),
    ] {
        refuse_write(&world, &skills, rel, want);
    }
    let agents = world.open(PathClass::Agents);
    refuse_write(&world, &agents, "agents/x/y.md", "shape");
    refuse_write(&world, &agents, "x/y.md", "shape");
    let run = world.open(PathClass::RunContext);
    refuse_write(&world, &run, "agents/x/y.md", "shape");
    assert_eq!(
        support::files_under(&world.claude().join("skills")),
        [""; 0]
    );
}

#[test]
fn dot_dot_and_dot_are_refused_in_every_position() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "..",
        "../a",
        "a/..",
        "a/../b",
        "a/b/..",
        "a/b/../..",
        "a/b/../../..",
        "../../../../etc/passwd",
    ] {
        refuse_write(&world, &skills, rel, "dot_dot");
    }
    for rel in [".", "./a", "a/.", "a/./b"] {
        refuse_write(&world, &skills, rel, "dot");
    }
}

#[test]
fn roots_drives_and_separators_are_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for (rel, want) in [
        ("/", "absolute"),
        ("//server/share/x", "absolute"),
        ("\\x", "absolute"),
        ("\\\\?\\C:\\x", "absolute"),
        ("C:", "drive_letter"),
        ("c:x", "drive_letter"),
        ("C:\\Windows\\x", "drive_letter"),
        ("z:/x", "drive_letter"),
        ("a\\..\\..\\x", "backslash"),
        ("a\\b", "backslash"),
        ("", "empty"),
        ("a//b", "empty"),
        ("a/b/", "empty"),
    ] {
        refuse_write(&world, &skills, rel, want);
    }
}

#[test]
fn windows_device_names_are_refused_with_any_extension_and_case() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "a/CON",
        "a/con",
        "a/Con.md",
        "a/NUL",
        "a/nul.txt",
        "a/PRN",
        "a/aux.json",
        "a/COM1",
        "a/com9.tar.gz",
        "a/LPT1",
        "a/lpt0",
        "a/CONIN$",
        "a/conout$",
        "a/COM¹",
        "a/lpt³.md",
        "a/NUL .txt",
        "con/SKILL.md",
    ] {
        refuse_write(&world, &skills, rel, "device_name");
    }
    // A name that only starts like a device is a different name.
    let root = &skills;
    assert!(
        root.write("a/console.md", b"ok\n", Flagged::Write)
            .unwrap()
            .written
    );
    assert!(
        root.write("a/com10", b"ok\n", Flagged::Write)
            .unwrap()
            .written
    );
}

#[test]
fn trailing_dots_and_spaces_are_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "a/SKILL.md.",
        "a/SKILL.md ",
        "a/settings.json.",
        "a./SKILL.md",
        "a /SKILL.md",
        "a/x...",
    ] {
        refuse_write(&world, &skills, rel, "trailing_dot_or_space");
    }
}

#[test]
fn refused_files_and_dirs_are_refused_at_any_depth_in_any_case() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "a/settings.json",
        "a/Settings.JSON",
        "a/b/settings.local.json",
        "a/SETTINGS.LOCAL.JSON",
        "a/.mcp.json",
        "a/.MCP.json",
        "a/CLAUDE.md",
        "a/claude.md",
        "a/Claude.Md",
        "a/CLAUDE.local.md",
        "a/AGENTS.md",
        "a/agents.MD",
    ] {
        refuse_write(&world, &skills, rel, "refused_file");
    }
    for rel in [
        "a/commands/x.md",
        "a/Hooks/x.sh",
        "a/b/RULES/x.md",
        "commands/x.md",
        "hooks/SKILL.md",
    ] {
        refuse_write(&world, &skills, rel, "refused_dir");
    }
    let run = world.open(PathClass::RunContext);
    for (rel, want) in [
        ("settings.json", "refused_file"),
        ("settings.local.json", "refused_file"),
        ("commands/x.md", "refused_dir"),
        ("hooks/x.json", "refused_dir"),
        ("rules/x.md", "refused_dir"),
        ("x.md", "shape"),
        ("skills", "shape"),
    ] {
        refuse_write(&world, &run, rel, want);
    }
}

#[test]
fn look_alikes_nul_and_non_utf8_names_are_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        // Fullwidth, Cyrillic, Greek, combining and compatibility spellings of refused names.
        "a/ｓettings.json",
        "a/settings\u{0430}.json",
        "a/CLAUDE\u{0410}.md",
        "a/\u{039C}CP.json",
        "a/settings.js\u{006F}\u{0301}n",
        "a/\u{FF0E}mcp.json",
        "a/settings\u{200B}.json",
        "a/SKILL.md\u{202E}",
        "a/x y",
        "a/x:stream",
        "a/x*",
        "a/x\ny",
    ] {
        refuse_write(&world, &skills, rel, "charset");
    }
    refuse_write(&world, &skills, "a/x\0y", "nul");
    refuse_write(&world, &skills, "a/SKILL.md\0", "nul");
    let before = world.outside_snapshot();
    let invalid = std::os::unix::ffi::OsStrExt::from_bytes(b"a/\xffSKILL.md");
    let invalid: &std::ffi::OsStr = invalid;
    let refusal = skills.write(invalid, b"x", Flagged::Write).unwrap_err();
    assert_eq!(rule(&refusal), "charset");
    assert_eq!(world.outside_snapshot(), before);
}

#[test]
fn hidden_names_and_over_long_paths_are_refused() {
    let world = World::new();
    let skills = world.open(PathClass::Skills);
    for rel in [
        "a/.env",
        "a/.git/config",
        ".claude/x",
        "a/.bma-tmp-0011223344556677",
    ] {
        refuse_write(&world, &skills, rel, "hidden");
    }
    let long = format!("a/{}", "x".repeat(101));
    refuse_write(&world, &skills, &long, "too_long");
    let longest = (0..60).map(|_| "abcdefgh").collect::<Vec<_>>().join("/");
    refuse_write(&world, &skills, &longest, "too_long");
    refuse_write(&world, &skills, "a/b/c/d/e/f/g/h/i", "too_deep");
    let name = format!("{}/SKILL.md", "a".repeat(65));
    refuse_write(&world, &skills, &name, "shape");
}
