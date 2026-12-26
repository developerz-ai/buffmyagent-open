//! Second names of a closed file: the links in the way of a path and where it ends ([`way`]), what
//! the links inside a folder with keys point at, and a hard link, which no rule by folder can hold.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::Metadata;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use crate::Why;

/// The most entries looked at below one folder with keys.
const MOST: usize = 20_000;

/// The most links followed on one way, as many as the kernel follows.
const LINKS: usize = 40;

/// How a path is reached.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Way {
    /// Every link that stands in it, in the order they are met. Whoever replaces one decides what
    /// the path leads to.
    pub(crate) links: Vec<PathBuf>,
    /// Where it ends, also while nothing is there: so that is closed before it is made.
    pub(crate) end: PathBuf,
}

impl Way {
    /// The links, and at last the end.
    pub(crate) fn places(self) -> impl Iterator<Item = PathBuf> {
        self.links.into_iter().chain([self.end])
    }
}

/// The names of `path`, the last one first.
fn names(path: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect();
    names.reverse();
    names
}

/// Follows the absolute `path` name by name.
pub(crate) fn way(path: &Path) -> Way {
    let mut at = PathBuf::from("/");
    let mut links = Vec::new();
    let mut rest = names(path);
    let mut followed = 0;
    while let Some(name) = rest.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(name);
        match std::fs::read_link(&next) {
            Ok(to) if followed < LINKS => {
                followed += 1;
                if to.is_absolute() {
                    at = "/".into();
                }
                rest.extend(names(&to));
                if !links.contains(&next) {
                    links.push(next);
                }
            }
            _ => at = next,
        }
    }
    Way { links, end: at }
}

/// Where `path` leads, with every link in its way followed: the one place an exception for it opens.
#[must_use]
pub fn leads(path: &Path) -> PathBuf {
    way(path).end
}

fn one_name(path: &Path, meta: &Metadata) -> Result<(), Why> {
    if meta.is_file() && meta.nlink() > 1 {
        return Err(Why::SecondName(path.to_owned()));
    }
    Ok(())
}

/// Looks through `folder` (or at the one file) to its end, and through every place a link leads to
/// from there, `folder` itself among them when it is one. Answers those places, the links between
/// them too. One the person `opened` to this server is named and not looked through: it reads what
/// lies there anyway.
///
/// # Errors
///
/// [`Why::SecondName`] for a file with a hard link, [`Why::Unread`] for a folder that cannot be
/// read, or when there are too many entries.
pub(crate) fn inside(folder: &Path, opened: &[PathBuf]) -> Result<Vec<PathBuf>, Why> {
    look(folder, opened, MOST)
}

/// The link that led to a place, and where it leads.
type From = Option<Rc<(PathBuf, PathBuf)>>;

/// Names the folder that stood in the way: where a link led, when one did. An exception for that one
/// passes over all that lies in it.
fn unread(at: &Path, from: &From, full: bool) -> Why {
    let link = from.as_ref().map(|from| from.0.clone());
    let folder = from.as_ref().map_or(at, |from| &from.1);
    Why::Unread {
        folder: folder.to_owned(),
        link,
        full,
    }
}

fn look(folder: &Path, opened: &[PathBuf], most: usize) -> Result<Vec<PathBuf>, Why> {
    let mut leads = BTreeSet::new();
    let mut open: Vec<(PathBuf, From)> = vec![(folder.to_owned(), None)];
    let mut seen = 0;
    while let Some((at, from)) = open.pop() {
        let meta = match std::fs::symlink_metadata(&at) {
            Ok(meta) => meta,
            // Nothing there yet, or gone between the listing and here: nothing to hold.
            Err(gone) if matches!(gone.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                continue;
            }
            Err(_) => return Err(unread(&at, &from, false)),
        };
        one_name(&at, &meta)?;
        if meta.is_symlink() {
            let Way { links, end } = way(&at);
            leads.extend(links.into_iter().filter(|link| *link != at));
            // Each place once: a link may lead back to where it lies.
            let new = leads.insert(end.clone());
            if new && !opened.iter().any(|place| end.starts_with(place)) {
                let from = Some(Rc::new((at, end.clone())));
                open.push((end, from));
            }
        } else if meta.is_dir() {
            for entry in std::fs::read_dir(&at).map_err(|_| unread(&at, &from, false))? {
                seen += 1;
                if seen > most {
                    return Err(unread(folder, &from, true));
                }
                let entry = entry.map_err(|_| unread(&at, &from, false))?;
                open.push((entry.path(), from.clone()));
            }
        }
    }
    Ok(leads.into_iter().collect())
}

/// The links directly in `folder`, each with its name.
pub(crate) fn directly_in(folder: &Path) -> Vec<(OsString, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .take(MOST)
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()))
        .map(|entry| (entry.file_name(), entry.path()))
        .collect()
}

#[cfg(test)]
#[path = "links_tests.rs"]
mod tests;
