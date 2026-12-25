//! The rules of one start, by path ([`Rules`]): the longest path that names a place, or a folder
//! above it, decides. Built from [`Reach`], the list in [`crate::places`] and what is on the disk.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use crate::links::{both, directly_in, inside};
use crate::mounts::{Mount, views};
use crate::places::{DEVICES, KEYS, SESSIONS, STARTED_FROM, TEMPORARY, WRITABLE};
use crate::{Exception, Reach, Why};

/// What a program may do with a file or folder and all below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Access {
    /// Nothing.
    Closed,
    /// Read, list and execute.
    Read,
    /// All of it.
    Write,
}

/// Which place has which access.
#[derive(Debug)]
pub(crate) struct Rules(BTreeMap<PathBuf, Access>);

/// What stays closed whatever the person allowed: the helper's own folders, the other workspaces,
/// where links among the helper's keys lead, and every other place these are mounted at.
fn never(reach: &Reach, mounts: &[Mount]) -> Result<Vec<PathBuf>, Why> {
    let mut never: Vec<PathBuf> = reach.closed.iter().flat_map(|path| both(path)).collect();
    for folder in &reach.keys {
        never.extend(inside(folder)?);
    }
    let elsewhere: Vec<PathBuf> = never.iter().flat_map(|path| views(mounts, path)).collect();
    never.extend(elsewhere);
    Ok(never)
}

fn within(path: &Path, places: &[PathBuf]) -> bool {
    places.iter().any(|place| path.starts_with(place))
}

fn hidden(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".")
}

impl Rules {
    /// The rules of `reach` on this disk.
    ///
    /// # Errors
    ///
    /// [`Why::Place`] for a home that is no folder of its own, [`Why::SecondName`] and
    /// [`Why::Unread`] for keys the rules cannot hold.
    pub(crate) fn new(reach: &Reach, mounts: &[Mount]) -> Result<Self, Why> {
        let home = reach.home.canonicalize().map_err(|_| Why::Place)?;
        if home.parent().is_none() || !home.is_dir() {
            return Err(Why::Place);
        }
        let mut rules = Self(BTreeMap::from([("/".into(), Access::Read)]));
        rules.system();
        rules.home(&home);
        rules.keys(&home, reach)?;
        let never = never(reach, mounts)?;
        rules.path(reach, &home, &never);
        rules.exceptions(reach, &never);
        for path in never {
            rules.0.insert(path, Access::Closed);
        }
        rules.mirror(mounts);
        for path in &reach.program {
            rules.set(path, Access::Read);
        }
        for path in &reach.own {
            rules.set(path, Access::Write);
        }
        Ok(rules)
    }

    fn system(&mut self) {
        for path in WRITABLE {
            self.set(Path::new(path), Access::Write);
        }
        for path in TEMPORARY {
            self.set(Path::new(path), Access::Closed);
        }
        self.0.insert("/dev".into(), Access::Closed);
        for path in DEVICES {
            self.0.insert(path.into(), Access::Write);
        }
    }

    /// The home: what is hidden may be read, for the programs installed there, and not written,
    /// since the session starts from it. Everything else is the person's work.
    fn home(&mut self, home: &Path) {
        self.0.insert(home.to_owned(), Access::Write);
        for entry in std::fs::read_dir(home).into_iter().flatten().flatten() {
            if hidden(&entry.file_name()) {
                self.0.insert(entry.path(), Access::Read);
            }
        }
        for folder in STARTED_FROM {
            for (name, lead) in directly_in(&home.join(folder)) {
                // A visible link in the home itself is the person's work, like a visible folder.
                if !folder.is_empty() || hidden(&name) {
                    self.0.entry(lead).or_insert(Access::Read);
                }
            }
        }
        self.set(&home.join("bin"), Access::Read);
    }

    /// Closes the person's keys and sessions.
    fn keys(&mut self, home: &Path, reach: &Reach) -> Result<(), Why> {
        for name in KEYS {
            for path in both(&home.join(name)) {
                for lead in inside(&path)? {
                    self.0.insert(lead, Access::Closed);
                }
                self.0.insert(path, Access::Closed);
            }
        }
        for name in SESSIONS {
            self.set(&home.join(name), Access::Closed);
        }
        if let Some(runtime) = &reach.runtime {
            self.set(runtime, Access::Closed);
        }
        Ok(())
    }

    /// Keeps the folders on `PATH` from being written. A program can have changed `PATH`, so a
    /// folder on it never opens a closed place, and the home itself does not count.
    fn path(&mut self, reach: &Reach, home: &Path, never: &[PathBuf]) {
        for path in reach.path.iter().flat_map(|folder| both(folder)) {
            let closed = self.of(&path) == Access::Closed || within(&path, never);
            if !closed && path != home {
                self.0.insert(path, Access::Read);
            }
        }
    }

    /// Opens what the person allowed this server, but nothing in a place of `never`.
    fn exceptions(&mut self, reach: &Reach, never: &[PathBuf]) {
        for exception in &reach.exceptions {
            let (path, access) = match exception {
                Exception::Read(path) => (path, Access::Read),
                Exception::Write(path) => (path, Access::Write),
                Exception::Socket(_) => continue,
            };
            for path in both(path) {
                if !within(&path, never) {
                    self.0.insert(path, access);
                }
            }
        }
    }

    fn set(&mut self, path: &Path, access: Access) {
        for path in both(path) {
            self.0.insert(path, access);
        }
    }

    /// Holds what is not writable at every other place where the same files are mounted.
    fn mirror(&mut self, mounts: &[Mount]) {
        let held: Vec<(PathBuf, Access)> = self
            .0
            .iter()
            .filter(|(path, access)| **access != Access::Write && path.parent().is_some())
            .flat_map(|(path, access)| views(mounts, path).into_iter().map(|view| (view, *access)))
            .collect();
        for (view, access) in held {
            let here = self.0.entry(view).or_insert(access);
            *here = (*here).min(access);
        }
    }

    /// The access of `path`.
    pub(crate) fn of(&self, path: &Path) -> Access {
        path.ancestors()
            .find_map(|at| self.0.get(at))
            .copied()
            .unwrap_or(Access::Closed)
    }

    fn below<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = (&'a PathBuf, Access)> {
        self.0
            .range::<Path, _>((Bound::Excluded(path), Bound::Unbounded))
            .take_while(move |(at, _)| at.starts_with(path))
            .map(|(at, access)| (at, *access))
    }

    /// A place below `path` has another access than `path` itself.
    pub(crate) fn splits(&self, path: &Path) -> bool {
        let here = self.of(path);
        self.below(path).any(|(_, access)| access != here)
    }

    /// The names directly in `path` that lead to a place with a rule of its own.
    pub(crate) fn names_in(&self, path: &Path) -> Vec<OsString> {
        let mut names: Vec<OsString> = self
            .below(path)
            .filter_map(|(at, _)| at.strip_prefix(path).ok()?.iter().next())
            .map(ToOwned::to_owned)
            .collect();
        names.dedup();
        names
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
