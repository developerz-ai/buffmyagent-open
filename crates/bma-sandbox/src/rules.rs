//! The rules of one start, by path ([`Rules`]): the longest path that names a place, or a folder
//! above it, decides. Built from [`Reach`], the list in [`crate::places`] and what is on the disk.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::ops::Bound;
use std::path::{Path, PathBuf};

use crate::home::hidden;
use crate::links::inside;
use crate::mode::{SHARED_MEMORY, SYSTEM};
use crate::mounts::{Mount, again, drives, views};
use crate::places::{DEVICES, MAIL, TEMPORARY, WRITABLE};
use crate::way::way;
use crate::{Exception, Mode, Reach, Why};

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
    pub(crate) places: BTreeMap<PathBuf, Access>,
    /// The home, at every place where the whole of it is mounted.
    pub(crate) homes: Vec<PathBuf>,
}

/// What stays closed whatever the person allowed: the helper's own folders, the other workspaces,
/// where links among the helper's keys lead, and every other place these are mounted at.
fn never(reach: &Reach, mounts: &[Mount]) -> Result<Vec<PathBuf>, Why> {
    let mut never: Vec<PathBuf> = reach
        .closed
        .iter()
        .flat_map(|path| way(path).places())
        .collect();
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

/// The exceptions that name where they lie themselves. One with a link in its way would open what
/// that link leads to by now.
fn plain(exceptions: &[Exception]) -> Vec<Exception> {
    let lies_there = |path: &Path| {
        let way = way(path);
        way.links.is_empty() && way.end == path
    };
    let each = exceptions.iter();
    each.filter(|each| each.path().is_none_or(lies_there))
        .cloned()
        .collect()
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
        // Outside the home, and in it.
        let (system, work) = match reach.mode {
            Mode::None => (Access::Read, Access::Write),
            Mode::Fs | Mode::FsNonet => (Access::Closed, Access::Closed),
        };
        let mut rules = Self {
            places: BTreeMap::from([("/".into(), system)]),
            homes,
        };
        rules.system(reach.mode, mounts);
        rules.home(&home, work);
        let never = never(reach, mounts)?;
        let exceptions = plain(&reach.exceptions);
        let mut closed = rules.names(&home, reach, &exceptions)?;
        closed.extend(never.iter().cloned());
        rules.programs(&home, reach, &closed);
        rules.exceptions(&exceptions, &never);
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

    fn system(&mut self, mode: Mode, mounts: &[Mount]) {
        let (places, access) = match mode {
            Mode::None => (WRITABLE, Access::Write),
            Mode::Fs | Mode::FsNonet => (SYSTEM, Access::Read),
        };
        for path in places {
            self.set(Path::new(path), access);
        }
        for path in TEMPORARY.iter().chain(MAIL) {
            self.set(Path::new(path), Access::Closed);
        }
        self.places.insert("/dev".into(), Access::Closed);
        let shared = |path: &str| mode != Mode::None && path == SHARED_MEMORY;
        for path in DEVICES.iter().filter(|path| !shared(path)) {
            self.places.insert(path.into(), Access::Write);
        }
        // The person has another home there, with keys and browsers in it.
        for drive in drives(mounts) {
            self.places.insert(drive.to_owned(), Access::Closed);
        }
    }

    /// Opens what the person allowed this server, but nothing in a place of `never`.
    fn exceptions(&mut self, exceptions: &[Exception], never: &[PathBuf]) {
        for exception in exceptions {
            let (path, access) = match exception {
                Exception::Read(path) => (path, Access::Read),
                Exception::Write(path) => (path, Access::Write),
                Exception::Socket(_) | Exception::OwnSockets => continue,
            };
            if !within(path, never) {
                self.places.insert(path.clone(), access);
            }
        }
    }

    /// Gives `path` this access where it lies, and lets nobody replace a link on the way there.
    fn set(&mut self, path: &Path, access: Access) {
        let way = way(path);
        for link in way.links {
            self.hold(link);
        }
        self.places.insert(way.end, access);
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
pub(crate) mod tests;
