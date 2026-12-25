//! Second names of a closed file: where a link in the way of a path leads, what the links inside
//! a folder with keys point at, and a hard link, which no rule by folder can hold.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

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

/// Looks through `folder` (or at the one file) to its end, and through every place a link leads to
/// from there, `folder` itself among them when it is one. Answers those places. One the person
/// `opened` to this server is named and not looked through: it reads what lies there anyway.
///
/// # Errors
///
/// [`Why::SecondName`] for a file with a hard link, [`Why::Unread`] for a folder that cannot be
/// read, or when there are too many entries.
pub(crate) fn inside(folder: &Path, opened: &[PathBuf]) -> Result<Vec<PathBuf>, Why> {
    look(folder, opened, MOST)
}

/// A link, and where it leads.
type Way = Option<Rc<(PathBuf, PathBuf)>>;

/// Names the folder that stood in the way: where a link led, when one did.
fn unread(at: &Path, way: &Way, full: bool) -> Why {
    let link = way.as_ref().map(|way| way.0.clone());
    let folder = way.as_ref().filter(|_| full).map_or(at, |way| &way.1);
    Why::Unread {
        folder: folder.to_owned(),
        link,
        full,
    }
}

fn look(folder: &Path, opened: &[PathBuf], most: usize) -> Result<Vec<PathBuf>, Why> {
    let mut leads = BTreeSet::new();
    let mut open: Vec<(PathBuf, Way)> = vec![(folder.to_owned(), None)];
    let mut seen = 0;
    while let Some((at, way)) = open.pop() {
        // Nothing there yet, or gone between the listing and here: nothing to hold.
        let Ok(meta) = std::fs::symlink_metadata(&at) else {
            continue;
        };
        one_name(&at, &meta)?;
        if meta.is_symlink() {
            for lead in both(&at).into_iter().skip(1) {
                // Each place once: a link may lead back to where it lies.
                let new = leads.insert(lead.clone());
                if new && !opened.iter().any(|place| lead.starts_with(place)) {
                    let way = Some(Rc::new((at.clone(), lead.clone())));
                    open.push((lead, way));
                }
            }
        } else if meta.is_dir() {
            for entry in std::fs::read_dir(&at).map_err(|_| unread(&at, &way, false))? {
                seen += 1;
                if seen > most {
                    return Err(unread(folder, &way, true));
                }
                let entry = entry.map_err(|_| unread(&at, &way, false))?;
                open.push((entry.path(), way.clone()));
            }
        }
    }
    Ok(leads.into_iter().collect())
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
        assert_eq!(inside(&ssh, &[]), Ok(vec![home.join("dots/id")]));
        std::fs::write(ssh.join("work/key"), "x").unwrap();
        std::fs::hard_link(ssh.join("work/key"), home.join("copy")).unwrap();
        assert_eq!(
            inside(&ssh, &[]),
            Err(Why::SecondName(ssh.join("work/key")))
        );
        assert_eq!(inside(&home.join("none"), &[]), Ok(Vec::new()));
    }

    #[test]
    fn a_folder_that_is_a_link_is_looked_through_like_any_other() {
        let (_dir, home) = home();
        let disk = home.join("usb/keys");
        std::fs::create_dir_all(disk.join("work")).unwrap();
        std::fs::create_dir_all(home.join("dots/more")).unwrap();
        for file in ["dots/id", "dots/more/id", "usb/keys/work/key"] {
            std::fs::write(home.join(file), "x").unwrap();
        }
        // The folder is a link, in it a link to a file, one to a folder, and one back to itself.
        symlink("usb/keys", home.join(".keys")).unwrap();
        symlink("../../dots/id", disk.join("id")).unwrap();
        symlink("../../../dots/more", disk.join("work/more")).unwrap();
        symlink("..", disk.join("work/up")).unwrap();
        let places = ["dots/id", "dots/more", "usb/keys"].map(|place| home.join(place));
        assert_eq!(inside(&home.join(".keys"), &[]), Ok(places.to_vec()));
        // A second name is told in the folder behind the link, and in one behind a link in there.
        for file in ["dots/more/id", "usb/keys/work/key"] {
            let copy = home.join("copy");
            std::fs::hard_link(home.join(file), &copy).unwrap();
            let told = inside(&home.join(".keys"), &[]);
            assert_eq!(told, Err(Why::SecondName(home.join(file))), "{file}");
            std::fs::remove_file(copy).unwrap();
        }
    }

    #[test]
    fn a_folder_too_large_is_named_with_the_link_to_it() {
        let (_dir, home) = home();
        let company = home.join("mnt/company");
        std::fs::create_dir_all(company.join("deep")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        for file in ["a", "b", "deep/c", "deep/d"] {
            std::fs::write(company.join(file), "x").unwrap();
        }
        let link = home.join(".ssh/work");
        symlink("../mnt/company", &link).unwrap();
        let ssh = home.join(".ssh");
        let full = |folder: &Path, link| {
            let folder = folder.to_owned();
            Err(Why::Unread {
                folder,
                link,
                full: true,
            })
        };
        assert_eq!(look(&ssh, &[], 3), full(&company, Some(link)));
        assert_eq!(look(&company, &[], 3), full(&company, None));
        assert_eq!(look(&ssh, &[], 6), Ok(vec![company.clone()]));
        // Opened to this server, it is named and holds nothing up.
        let opened = [home.join("mnt")];
        assert_eq!(look(&ssh, &opened, 3), Ok(vec![company.clone()]));
        // What the person opened is no reason to pass over the folder with the keys itself.
        assert_eq!(
            look(&company, std::slice::from_ref(&company), 3),
            full(&company, None)
        );
    }
}
