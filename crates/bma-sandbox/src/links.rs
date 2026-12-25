//! Second names of a closed file: where a link in the way of a path leads, what the links inside
//! a folder with keys point at, and a hard link, which no rule by folder can hold.

use std::ffi::OsString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::Why;

/// The most entries looked at below one folder with keys.
const MOST: usize = 20_000;

/// The files and folders behind `path`: with every link in its way followed. What does not exist
/// keeps its name below the nearest folder that does, so it is closed before it is made.
fn real(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(found) = at.canonicalize() {
            return Some(rest.iter().rev().fold(found, |path, name| path.join(name)));
        }
        rest.push(at.file_name()?);
        at = at.parent()?;
    }
}

/// `path` as it is reached: the place itself, and, when a link stands there, where it leads,
/// even while nothing is there.
pub(crate) fn both(path: &Path) -> Vec<PathBuf> {
    let itself = path
        .parent()
        .and_then(real)
        .zip(path.file_name())
        .map(|(parent, name)| parent.join(name));
    let leads = std::fs::read_link(path)
        .ok()
        .and_then(|to| real(&path.parent()?.join(to)));
    let mut out: Vec<PathBuf> = itself.or_else(|| real(path)).into_iter().collect();
    for more in [real(path), leads].into_iter().flatten() {
        if !out.contains(&more) {
            out.push(more);
        }
    }
    out
}

fn one_name(path: &Path, meta: &Metadata) -> Result<(), Why> {
    if meta.is_file() && meta.nlink() > 1 {
        return Err(Why::SecondName(path.to_owned()));
    }
    Ok(())
}

/// Looks through `folder` (or at the one file) to its end: where its links lead.
///
/// # Errors
///
/// [`Why::SecondName`] for a file with a hard link, [`Why::Unread`] for a folder that cannot be
/// read or has too many entries.
pub(crate) fn inside(folder: &Path) -> Result<Vec<PathBuf>, Why> {
    let Ok(meta) = std::fs::symlink_metadata(folder) else {
        return Ok(Vec::new());
    };
    one_name(folder, &meta)?;
    let unread = |path: &Path| Why::Unread(path.to_owned());
    let mut leads = Vec::new();
    let mut open = vec![folder.to_owned()];
    let mut seen = 0;
    while let Some(at) = open.pop() {
        if !std::fs::symlink_metadata(&at).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        for entry in std::fs::read_dir(&at).map_err(|_| unread(&at))? {
            let path = entry.map_err(|_| unread(&at))?.path();
            seen += 1;
            if seen > MOST {
                return Err(unread(folder));
            }
            // Gone between the listing and here: nothing to hold.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            one_name(&path, &meta)?;
            if meta.is_symlink() {
                leads.extend(both(&path).into_iter().skip(1));
            } else if meta.is_dir() {
                open.push(path);
            }
        }
    }
    Ok(leads)
}

/// The links directly in `folder`, each with where it leads.
pub(crate) fn directly_in(folder: &Path) -> Vec<(OsString, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .take(MOST)
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()))
        .flat_map(|entry| {
            let name = entry.file_name();
            let leads = both(&entry.path()).into_iter().skip(1);
            leads.map(move |lead| (name.clone(), lead))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join("dots/ssh")).unwrap();
        (dir, home)
    }

    #[test]
    fn a_link_and_the_place_it_leads_to_are_both_named() {
        let (_dir, home) = home();
        symlink("dots/ssh", home.join(".ssh")).unwrap();
        symlink(home.join("usb/keys"), home.join(".gnupg")).unwrap();
        assert_eq!(
            both(&home.join(".ssh")),
            [home.join(".ssh"), home.join("dots/ssh")]
        );
        // Nothing is there yet: a disk that is not plugged in.
        assert_eq!(
            both(&home.join(".gnupg")),
            [home.join(".gnupg"), home.join("usb/keys")]
        );
        assert_eq!(both(&home.join(".aws/x")), [home.join(".aws/x")]);
    }

    #[test]
    fn a_hard_link_is_told_and_a_link_inside_is_followed() {
        let (_dir, home) = home();
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(ssh.join("work")).unwrap();
        std::fs::write(home.join("dots/id"), "x").unwrap();
        symlink("../../dots/id", ssh.join("work/id")).unwrap();
        assert_eq!(inside(&ssh), Ok(vec![home.join("dots/id")]));
        std::fs::write(ssh.join("work/key"), "x").unwrap();
        std::fs::hard_link(ssh.join("work/key"), home.join("copy")).unwrap();
        assert_eq!(inside(&ssh), Err(Why::SecondName(ssh.join("work/key"))));
        assert_eq!(inside(&home.join("none")), Ok(Vec::new()));
    }
}
