//! Every `CLAUDE.md` is also an `AGENTS.md`: some agents load the one name, some the other. The
//! second is a link beside the first, never a text of its own: two texts drift, and a reader cannot
//! tell which one is current.
//!
//! Git for Windows without `core.symlinks` checks a link out as a file that holds the name of its
//! target. There such a file is the link; on Linux and macOS, which judge the same commit, it is a
//! text somebody wrote.
//!
//! The one at the root is loaded into every session of every agent, and some read no more than its
//! first 16,000 characters. So it stays under that, and the detail of a crate is beside the crate.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const BRAIN: &str = "CLAUDE.md";
const LINK: &str = "AGENTS.md";
/// The root page has fewer characters than this.
const ROOT_LIMIT: usize = 16_000;

/// An agent file: its path from the root, and what it links to, `None` when it has a text.
type AgentFile = (PathBuf, Option<String>);

/// What the entry at `path` links to, on this system's checkout.
fn target_of(path: &Path) -> Option<String> {
    if let Ok(target) = fs::read_link(path) {
        return Some(target.to_string_lossy().into_owned());
    }
    let text =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    (cfg!(windows) && text == BRAIN).then_some(text)
}

/// Every `CLAUDE.md` and `AGENTS.md` under `dir`. Build output, dependencies and git's own folder
/// are skipped, and so is `.claude/worktrees`, which holds other checkouts.
fn agent_files(root: &Path, dir: &Path, found: &mut Vec<AgentFile>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        let (path, name) = (entry.path(), entry.file_name());
        // The entry's own type: a link to a folder is not walked.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let skipped = ["target", "node_modules", "worktrees", ".git"];
            if !skipped.iter().any(|skip| name == *skip) {
                agent_files(root, &path, found);
            }
        } else if name == BRAIN || name == LINK {
            let relative = path.strip_prefix(root).expect("a path under the root");
            found.push((relative.to_owned(), target_of(&path)));
        }
    }
}

/// What is wrong with the agent files, one line per folder, each with its fix.
fn unlinked(files: &[AgentFile]) -> Vec<String> {
    let mut folders: BTreeMap<String, [Option<&Option<String>>; 2]> = BTreeMap::new();
    for (path, target) in files {
        let parent = path
            .parent()
            .map(|dir| dir.to_string_lossy().replace('\\', "/"));
        let folder = match parent.as_deref() {
            None | Some("") => ".".to_owned(),
            Some(dir) => dir.to_owned(),
        };
        let slot = usize::from(path.ends_with(LINK));
        folders.entry(folder).or_default()[slot] = Some(target);
    }
    let wrong = |(folder, pair): (String, [Option<&Option<String>>; 2])| {
        let what = match pair {
            [None, _] => format!("{LINK} without a {BRAIN}: write the text there"),
            [Some(Some(_)), _] => format!("{BRAIN} is a link: put the text there"),
            [_, None] => format!("no {LINK}: ln -s {BRAIN} {folder}/{LINK}"),
            [_, Some(None)] => {
                format!("{LINK} has a text of its own: move it into {BRAIN}, then link it")
            }
            [_, Some(Some(target))] if target != BRAIN => format!("{LINK} links to {target}"),
            _ => return None,
        };
        Some(format!("{folder}: {what}"))
    };
    folders.into_iter().filter_map(wrong).collect()
}

#[test]
fn a_planted_folder_without_its_link_is_found() {
    let text = |path: &str| (PathBuf::from(path), None);
    let link = |path: &str, target: &str| (PathBuf::from(path), Some(target.to_owned()));
    let right = [
        text("CLAUDE.md"),
        link("AGENTS.md", BRAIN),
        text("crates/a/CLAUDE.md"),
        link("crates/a/AGENTS.md", BRAIN),
    ];
    assert_eq!(unlinked(&right), Vec::<String>::new());
    let wrong = [
        text("CLAUDE.md"),
        text("AGENTS.md"),
        text("crates/a/CLAUDE.md"),
        text("crates/b/CLAUDE.md"),
        link("crates/b/AGENTS.md", "../../CLAUDE.md"),
        link("crates/c/AGENTS.md", BRAIN),
        link("crates/d/CLAUDE.md", LINK),
        text("crates/d/AGENTS.md"),
    ];
    assert_eq!(
        unlinked(&wrong),
        [
            ".: AGENTS.md has a text of its own: move it into CLAUDE.md, then link it",
            "crates/a: no AGENTS.md: ln -s CLAUDE.md crates/a/AGENTS.md",
            "crates/b: AGENTS.md links to ../../CLAUDE.md",
            "crates/c: AGENTS.md without a CLAUDE.md: write the text there",
            "crates/d: CLAUDE.md is a link: put the text there",
        ]
    );
}

#[test]
fn every_claude_md_has_its_agents_md_link() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    agent_files(&root, &root, &mut files);
    // The read is not empty: it found the contract at the root.
    assert!(files.iter().any(|(path, _)| path == Path::new(BRAIN)));
    assert_eq!(unlinked(&files), Vec::<String>::new());
}

#[test]
fn the_root_page_is_short_enough_to_be_read_whole() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(BRAIN);
    let length = fs::read_to_string(path).unwrap().chars().count();
    assert!(
        length < ROOT_LIMIT,
        "{BRAIN} has {length} characters, {ROOT_LIMIT} is too many: move the detail of a crate \
         into the {BRAIN} beside that crate"
    );
}
