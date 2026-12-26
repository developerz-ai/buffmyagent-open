//! The hidden folders of a home that are opened: those with programs in them ([`PROGRAMS`]) and
//! those on the person's `PATH`. Only reading, and never a token inside.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::links::way;
use crate::places::{BROWSERS, PROGRAMS, TOKENS};

/// How far below an opened folder a token is looked for: far enough for
/// `.nvm/versions/node/v22.1.0/etc/npmrc`.
const DEEP: usize = 5;
/// The most entries looked at below one opened folder.
const MOST: usize = 20_000;
/// Folders of packages. Thousands of files somebody published, so none is the person's token.
const PACKAGES: &[&str] = &["dist-packages", "node_modules", "site-packages"];

/// An opened folder, and the tokens inside it, which stay closed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Opened {
    pub(crate) folder: PathBuf,
    /// The links on the way to it: whoever replaces one decides which programs run.
    pub(crate) links: Vec<PathBuf>,
    pub(crate) tokens: Vec<PathBuf>,
}

/// Every file or folder below `folder` that is named like a token; `None` when it cannot be looked
/// through, and then it is not opened.
fn tokens_in(folder: &Path) -> Option<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut open = vec![(folder.to_owned(), 0)];
    let mut seen = 0;
    while let Some((at, depth)) = open.pop() {
        for entry in std::fs::read_dir(&at).ok()? {
            let entry = entry.ok()?;
            seen += 1;
            if seen > MOST {
                return None;
            }
            let (name, path) = (entry.file_name(), entry.path());
            let named = |list: &[&str]| list.iter().any(|each| name == *each);
            if named(TOKENS) {
                found.extend(way(&path).places());
            } else if depth + 1 < DEEP
                && !named(PACKAGES)
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                open.push((path, depth + 1));
            }
        }
    }
    Some(found)
}

/// Whether `folder` lies beside every place of `closed`: inside none, and holding none.
fn beside(folder: &Path, closed: &[PathBuf]) -> bool {
    !closed
        .iter()
        .any(|each| folder.starts_with(each) || each.starts_with(folder))
}

/// The browsers Playwright downloaded: a known name and a revision, and nothing else that lies there.
fn browsers(home: &Path) -> Vec<PathBuf> {
    let (folder, known) = BROWSERS;
    // Playwright's name for one built for an older system: `webkit_ubuntu20.04_x64_special`.
    let special =
        |name: &str| name.ends_with("_special") && known.iter().any(|each| name.starts_with(each));
    let is_browser = |name: &str| {
        name.rsplit_once('-').is_some_and(|(name, revision)| {
            (known.contains(&name) || special(name))
                && !revision.is_empty()
                && revision.bytes().all(|byte| byte.is_ascii_digit())
        })
    };
    std::fs::read_dir(home.join(folder))
        .into_iter()
        .flatten()
        .flatten()
        .take(MOST)
        .filter(|entry| entry.file_name().to_str().is_some_and(is_browser))
        .map(|entry| entry.path())
        .collect()
}

/// The folders with programs that are there. One that is a link into a closed place, or above
/// one, is left out.
pub(crate) fn programs(home: &Path, closed: &[PathBuf]) -> Vec<Opened> {
    PROGRAMS
        .iter()
        .map(|name| home.join(name))
        .chain(browsers(home))
        .map(|folder| way(&folder))
        .filter(|way| beside(&way.end, closed))
        .filter_map(|way| {
            Some(Opened {
                tokens: tokens_in(&way.end)?,
                folder: way.end,
                links: way.links,
            })
        })
        .collect()
}

/// Whether a program lies directly in `folder`: an executable file, or a link to one. A folder has
/// the same bit and is none.
fn has_program(folder: &Path) -> bool {
    let program = |path: PathBuf| {
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    };
    std::fs::read_dir(folder).is_ok_and(|entries| {
        let mut entries = entries.take(MOST).filter_map(Result::ok);
        entries.any(|entry| program(entry.path()))
    })
}

/// Whether a closed folder on the person's `PATH` may be opened. A program can have changed `PATH`,
/// so only one with a program in it is, further down in the home than directly in it, that lies
/// outside every place closed by name or by the helper and holds none of those and no token.
pub(crate) fn counts(folder: &Path, home: &Path, closed: &[PathBuf]) -> bool {
    let below = folder.strip_prefix(home);
    below.is_ok_and(|below| below.components().count() > 1)
        && beside(folder, closed)
        && has_program(folder)
        && tokens_in(folder).is_some_and(|tokens| tokens.is_empty())
}

#[cfg(test)]
mod tests {
    use std::fs::{Permissions, create_dir_all, set_permissions, write};
    use std::os::unix::fs::symlink;

    use super::*;

    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        (dir, home)
    }

    #[test]
    fn a_downloaded_browser_is_opened_and_a_profile_beside_it_is_not() {
        let (_dir, home) = home();
        let at = home.join(".cache/ms-playwright");
        for name in [
            "chromium-1260",
            "chromium_headless_shell-1260",
            "firefox_beta-1489",
            "webkit_ubuntu20.04_x64_special-2092",
            "mcp-chrome-profile",
            "mcp-chromium-1260",
            "chromium-profile",
            "chromium-profile-1260",
            "chromium_profile-1260",
            "chromium",
        ] {
            create_dir_all(at.join(name)).unwrap();
        }
        let mut opened: Vec<PathBuf> = programs(&home, &[])
            .into_iter()
            .map(|opened| opened.folder)
            .collect();
        opened.sort();
        assert_eq!(
            opened,
            [
                "chromium-1260",
                "chromium_headless_shell-1260",
                "firefox_beta-1489",
                "webkit_ubuntu20.04_x64_special-2092",
            ]
            .map(|name| at.join(name))
        );
    }

    #[test]
    fn a_token_planted_in_any_opened_folder_is_found() {
        let (_dir, home) = home();
        let mut planted = Vec::new();
        for (at, folder) in PROGRAMS.iter().enumerate() {
            // Directly in it, and as deep as a runtime keeps its settings.
            let token = TOKENS[at % TOKENS.len()];
            for below in ["", "node/v1/etc"] {
                let place = home.join(folder).join(below);
                create_dir_all(&place).unwrap();
                write(place.join(token), "x").unwrap();
                planted.push(place.join(token));
            }
        }
        let mut found: Vec<PathBuf> = programs(&home, &[])
            .into_iter()
            .flat_map(|opened| opened.tokens)
            .collect();
        found.sort();
        planted.sort();
        assert_eq!(found, planted);
    }

    fn program(path: PathBuf) {
        create_dir_all(path.parent().unwrap()).unwrap();
        write(&path, "x").unwrap();
        set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_folder_on_the_path_counts_only_beside_every_closed_place() {
        let (dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        for folder in [
            ".ssh/bin",
            ".tool/bin",
            ".cargo/bin",
            ".deep/all",
            ".leaky/bin",
        ] {
            program(home.join(folder).join("run"));
        }
        for folder in [
            home.clone(),
            home.join(".tool"),
            outside.path().join("a/bin"),
        ] {
            program(folder.join("run"));
        }
        write(home.join(".leaky/bin/credentials"), "x").unwrap();
        let closed = [
            home.join(".ssh"),
            home.join(".cargo/credentials.toml"),
            home.join(".deep/all/secret"),
        ];
        for folder in [".cargo/bin", ".tool/bin"] {
            assert!(counts(&home.join(folder), &home, &closed), "{folder}");
        }
        for folder in [
            "",
            ".tool",
            ".ssh/bin",
            ".deep/all",
            ".leaky/bin",
            ".tool/gone",
        ] {
            assert!(!counts(&home.join(folder), &home, &closed), "{folder}");
        }
        let tools = outside.path().join("a/bin");
        for elsewhere in [Path::new("/"), dir.path(), tools.as_path()] {
            assert!(
                !counts(elsewhere, &home, &closed),
                "{}",
                elsewhere.display()
            );
        }
    }

    #[test]
    fn a_folder_on_the_path_counts_only_with_a_program_directly_in_it() {
        let (_dir, home) = home();
        let at = |path: &str| home.join(".tool").join(path);
        program(at("real/run"));
        program(at("below/more/run"));
        for folder in ["none", "logs", "linked", "folder"] {
            create_dir_all(at(folder)).unwrap();
        }
        write(at("logs/a.log"), "x").unwrap();
        symlink("../real/run", at("linked/run")).unwrap();
        symlink("../real", at("folder/run")).unwrap();
        for (folder, counted) in [
            ("real", true),
            ("linked", true),
            ("none", false),
            // A file without the bit, a link to a folder, and a program one level further down.
            ("logs", false),
            ("folder", false),
            ("below", false),
        ] {
            assert_eq!(counts(&at(folder), &home, &[]), counted, "{folder}");
        }
    }

    #[test]
    fn a_folder_with_programs_that_leads_into_a_closed_place_is_left_out() {
        let (_dir, home) = home();
        create_dir_all(home.join(".ssh")).unwrap();
        create_dir_all(home.join(".cargo")).unwrap();
        symlink("../.ssh", home.join(".cargo/bin")).unwrap();
        let opened = programs(&home, &[home.join(".ssh")]);
        assert!(opened.iter().all(|each| each.folder != home.join(".ssh")));
    }
}
