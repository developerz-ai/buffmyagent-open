//! The rules of one start, by path ([`Rules`]): the longest path that names a place, or a folder
//! above it, decides. Built from [`Reach`], the list in [`crate::places`] and what is on the disk.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use crate::links::{both, directly_in, inside};
use crate::mounts::{Mount, again, views};
use crate::opened::{counts, programs};
use crate::places::{DEVICES, KEYS, MAIL, SESSIONS, STARTED_FROM, TEMPORARY, WRITABLE};
use crate::{Exception, Reach, Why};

/// What a program may do with a file or folder and all below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Access {
    /// Nothing.
    Closed,
    /// Read, list and execute.
    Read,
    /// All of it, but a socket somebody listens on there.
    Write,
    /// All of it, sockets too: a folder made for this server.
    Own,
}

/// Which place has which access.
#[derive(Debug)]
pub(crate) struct Rules {
    places: BTreeMap<PathBuf, Access>,
    /// The home, at every place where the whole of it is mounted.
    homes: Vec<PathBuf>,
}

/// What stays closed whatever the person allowed: the helper's own folders, the other workspaces,
/// where links among the helper's keys lead, and every other place these are mounted at.
fn never(reach: &Reach, mounts: &[Mount]) -> Result<Vec<PathBuf>, Why> {
    let mut never: Vec<PathBuf> = reach.closed.iter().flat_map(|path| both(path)).collect();
    for folder in &reach.keys {
        never.extend(inside(folder, &[])?);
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
        let mut homes = again(mounts, &home);
        homes.push(home.clone());
        let mut rules = Self {
            places: BTreeMap::from([("/".into(), Access::Read)]),
            homes,
        };
        rules.system();
        rules.home(&home);
        let never = never(reach, mounts)?;
        let mut closed = rules.names(&home, reach)?;
        closed.extend(never.iter().cloned());
        rules.programs(&home, reach, &closed);
        rules.exceptions(reach, &never);
        for path in never {
            rules.places.insert(path, Access::Closed);
        }
        rules.mirror(mounts);
        for path in &reach.program {
            rules.set(path, Access::Read);
        }
        for path in &reach.own {
            rules.set(path, Access::Own);
        }
        Ok(rules)
    }

    fn system(&mut self) {
        for path in WRITABLE {
            self.set(Path::new(path), Access::Write);
        }
        for path in TEMPORARY.iter().chain(MAIL) {
            self.set(Path::new(path), Access::Closed);
        }
        self.places.insert("/dev".into(), Access::Closed);
        for path in DEVICES {
            self.places.insert(path.into(), Access::Write);
        }
    }

    /// The home: every hidden place is closed, everything else is the person's work. What the
    /// session starts from lies in hidden places; where a link there leads to a visible file, that
    /// file may be read and not written.
    fn home(&mut self, home: &Path) {
        self.places.insert(home.to_owned(), Access::Write);
        for entry in std::fs::read_dir(home).into_iter().flatten().flatten() {
            if hidden(&entry.file_name()) {
                self.places.insert(entry.path(), Access::Closed);
            }
        }
        for folder in STARTED_FROM {
            for (name, lead) in directly_in(&home.join(folder)) {
                // A visible link in the home itself is the person's work, like a visible folder.
                if !folder.is_empty() || hidden(&name) {
                    self.hold(lead);
                }
            }
        }
        for path in both(&home.join("bin")) {
            self.hold(path);
        }
    }

    /// Takes the right to write from a place that has it. Opens nothing.
    fn hold(&mut self, path: PathBuf) {
        if self.of(&path) == Access::Write {
            self.places.insert(path, Access::Read);
        }
    }

    /// Closes the person's keys and sessions by their names, and answers where they lie.
    fn names(&mut self, home: &Path, reach: &Reach) -> Result<Vec<PathBuf>, Why> {
        let mut named = Vec::new();
        let opened: Vec<PathBuf> = reach
            .exceptions
            .iter()
            .filter_map(|each| match each {
                Exception::Read(path) | Exception::Write(path) => Some(both(path)),
                Exception::Socket(_) | Exception::OwnSockets => None,
            })
            .flatten()
            .collect();
        for name in KEYS {
            for path in both(&home.join(name)) {
                named.extend(inside(&path, &opened)?);
                named.push(path);
            }
        }
        let sessions = SESSIONS.iter().map(|name| home.join(name));
        for path in sessions.chain(reach.runtime.clone()) {
            named.extend(both(&path));
        }
        for path in &named {
            self.places.insert(path.clone(), Access::Closed);
        }
        Ok(named)
    }

    /// Opens the hidden folders with programs in them, for reading, and holds those on `PATH`.
    fn programs(&mut self, home: &Path, reach: &Reach, closed: &[PathBuf]) {
        for opened in programs(home, closed) {
            self.places.insert(opened.folder, Access::Read);
            for token in opened.tokens {
                self.places.insert(token, Access::Closed);
            }
        }
        for folder in reach.path.iter().flat_map(|folder| both(folder)) {
            if self.of(&folder) == Access::Closed && counts(&folder, home, closed) {
                self.places.insert(folder, Access::Read);
            } else if !home.starts_with(&folder) {
                self.hold(folder);
            }
        }
    }

    /// Opens what the person allowed this server, but nothing in a place of `never`.
    fn exceptions(&mut self, reach: &Reach, never: &[PathBuf]) {
        for exception in &reach.exceptions {
            let (path, access) = match exception {
                Exception::Read(path) => (path, Access::Read),
                Exception::Write(path) => (path, Access::Write),
                Exception::Socket(_) | Exception::OwnSockets => continue,
            };
            for path in both(path) {
                if !within(&path, never) {
                    self.places.insert(path, access);
                }
            }
        }
    }

    fn set(&mut self, path: &Path, access: Access) {
        for path in both(path) {
            self.places.insert(path, access);
        }
    }

    /// Holds what is not writable at every other place where the same files are mounted.
    fn mirror(&mut self, mounts: &[Mount]) {
        let held: Vec<(PathBuf, Access)> = self
            .places
            .iter()
            .filter(|(path, access)| **access < Access::Write && path.parent().is_some())
            .flat_map(|(path, access)| views(mounts, path).into_iter().map(|view| (view, *access)))
            .collect();
        for (view, access) in held {
            let here = self.places.entry(view).or_insert(access);
            *here = (*here).min(access);
        }
    }

    /// `path` lies directly in the home and is hidden.
    fn hidden_at_home(&self, path: &Path) -> bool {
        path.file_name().is_some_and(hidden)
            && path
                .parent()
                .is_some_and(|above| self.homes.iter().any(|home| home == above))
    }

    /// The access of `path`. A hidden place of the home is closed by its name, so one that was
    /// made after the rules is closed too.
    pub(crate) fn of(&self, path: &Path) -> Access {
        path.ancestors()
            .find_map(|at| {
                let own = self.places.get(at).copied();
                own.or_else(|| self.hidden_at_home(at).then_some(Access::Closed))
            })
            .unwrap_or(Access::Closed)
    }

    fn below<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = (&'a PathBuf, Access)> {
        self.places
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
