//! What a mode leaves of the rules. They are built as for a program without one, and the mode only
//! takes away from them: what is closed or held without it stays so in it, also inside a folder the
//! person opened.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::links::directly_in;
use crate::mode::{SHARED_MEMORY, SYSTEM};
use crate::opened::{counts, is_program};
use crate::places::DEVICES;
use crate::rules::{Access, Rules};
use crate::way::way;
use crate::{Exception, Reach};

/// What the rules without a mode found out.
pub(crate) struct Found<'a> {
    pub(crate) home: &'a Path,
    /// The folders opened for the programs in them.
    pub(crate) programs: Vec<PathBuf>,
    /// The places closed by name.
    pub(crate) closed: &'a [PathBuf],
    pub(crate) exceptions: &'a [Exception],
}

impl Rules {
    /// The most a mode leaves of each place: the system and the programs to read, and what the
    /// person opened.
    pub(crate) fn left(&self, reach: &Reach, found: Found<'_>) -> Self {
        let mut left = Self {
            places: BTreeMap::from([("/".into(), Access::Closed)]),
            homes: self.homes.clone(),
        };
        for path in SYSTEM {
            left.set(Path::new(path), Access::Read);
        }
        for path in DEVICES.iter().filter(|path| **path != SHARED_MEMORY) {
            left.places.insert(path.into(), Access::Write);
        }
        left.places.insert(found.home.to_owned(), Access::Closed);
        let programs = found.programs.into_iter();
        left.places
            .extend(programs.map(|path| (path, Access::Read)));
        left.exceptions(found.exceptions, &[]);
        for folder in &reach.path {
            let end = way(folder).end;
            if left.of(&end) == Access::Closed && counts(&end, found.home, found.closed) {
                left.programs_in(&end);
            }
            if left.of(&end) != Access::Closed {
                left.programs_behind(&end);
            }
        }
        left
    }

    /// Opens the programs the links in a folder on `PATH` lead to, each of them alone: what lies
    /// beside one can be the person's work.
    fn programs_behind(&mut self, folder: &Path) {
        for (_, link) in directly_in(folder) {
            let end = way(&link).end;
            if self.of(&end) == Access::Closed && is_program(&end) {
                self.places.insert(end, Access::Read);
            }
        }
    }

    /// Opens the programs of a folder on `PATH`, and no folder in it: it can be the person's work.
    fn programs_in(&mut self, folder: &Path) {
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                self.places.entry(entry.path()).or_insert(Access::Closed);
            }
        }
        self.places.insert(folder.to_owned(), Access::Read);
    }

    /// Takes from each place what `left` does not leave it.
    pub(crate) fn keep(&mut self, left: &Self) {
        let places = self.places.keys().chain(left.places.keys());
        self.places = places
            .map(|path| (path.clone(), self.of(path).min(left.of(path))))
            .collect();
    }
}

#[cfg(test)]
#[path = "kept_tests.rs"]
mod tests;
