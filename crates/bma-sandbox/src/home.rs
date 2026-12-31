//! The person's home in the rules ([`Rules`]): what is hidden there is closed, what is visible is
//! their work, and what a link leads to is as closed as the link.

use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::links::{directly_in, inside};
use crate::opened::{counts, programs};
use crate::places::{COMMANDS, DEVICES, KEYS, LINKED_FROM, SESSIONS};
use crate::rules::{Access, Rules};
use crate::way::way;
use crate::{Exception, Reach, Why};

/// Whose `path` is; `None` while nothing is there.
fn owner(path: &Path) -> Option<u32> {
    std::fs::metadata(path).ok().map(|meta| meta.uid())
}

pub(crate) fn hidden(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".")
}

impl Rules {
    /// The home: every hidden place is closed, everything else is the person's work. What a hidden
    /// link leads to is closed like the place of the link: a tool's settings are no less private
    /// for lying among the dotfiles.
    pub(crate) fn home(&mut self, home: &Path) {
        self.places.insert(home.to_owned(), Access::Write);
        for entry in std::fs::read_dir(home).into_iter().flatten().flatten() {
            if hidden(&entry.file_name()) {
                self.places.insert(entry.path(), Access::Closed);
            }
        }
        // A visible link in the home itself is the person's work, like a visible folder.
        let links = directly_in(home).into_iter();
        let links = links.filter(|(name, _)| hidden(name));
        let below = LINKED_FROM.iter().map(|folder| home.join(folder));
        for (_, link) in links.chain(below.flat_map(|folder| directly_in(&folder))) {
            self.behind(&link, home);
        }
    }

    /// Closes where the hidden `link` leads. Passed over is what holds the home, what has its access
    /// already, such as `/dev/null`, and what is the system's: programs lie behind `~/.nix-profile`.
    fn behind(&mut self, link: &Path, home: &Path) {
        let way = way(link);
        for link in way.links {
            self.hold(link);
        }
        let of_the_system = self.of(&way.end) == Access::Read
            && owner(&way.end).is_some_and(|its| Some(its) != owner(home));
        if !home.starts_with(&way.end) && !of_the_system {
            self.places.entry(way.end).or_insert(Access::Closed);
        }
    }

    /// Takes the right to write from a place that has it. Opens nothing, and leaves alone what
    /// holds the home.
    pub(crate) fn hold(&mut self, path: PathBuf) {
        let above = self.homes.iter().any(|home| home.starts_with(&path));
        if !above && self.of(&path) == Access::Write {
            self.places.insert(path, Access::Read);
        }
    }

    /// Closes the person's keys and sessions by their names, and answers where they lie.
    pub(crate) fn names(
        &mut self,
        home: &Path,
        reach: &Reach,
        exceptions: &[Exception],
    ) -> Result<Vec<PathBuf>, Why> {
        let mut named = Vec::new();
        let opened: Vec<PathBuf> = exceptions
            .iter()
            .filter_map(|each| match each {
                Exception::Read(path) | Exception::Write(path) => Some(path.clone()),
                Exception::Socket(_) | Exception::OwnSockets => None,
            })
            .collect();
        for name in KEYS {
            let path = home.join(name);
            named.extend(inside(&path, &opened)?);
            named.extend(way(&path).places());
        }
        let sessions = SESSIONS.iter().map(|name| home.join(name));
        for path in sessions.chain(reach.runtime.clone()) {
            named.extend(way(&path).places());
        }
        // Nobody keeps a history that is a link to `/dev/null`, and every program needs that one.
        named.retain(|path| !DEVICES.iter().any(|device| path == Path::new(device)));
        for path in &named {
            self.places.insert(path.clone(), Access::Closed);
        }
        Ok(named)
    }

    /// Opens the hidden folders with programs in them, for reading. Holds those on `PATH`, and the
    /// programs the links in there lead to: the person starts them by their names. Answers which
    /// folders are opened whatever is on `PATH`.
    pub(crate) fn programs(
        &mut self,
        home: &Path,
        reach: &Reach,
        closed: &[PathBuf],
    ) -> Vec<PathBuf> {
        let mut folders = Vec::new();
        for opened in programs(home, closed) {
            for link in opened.links {
                self.hold(link);
            }
            self.places.insert(opened.folder.clone(), Access::Read);
            folders.push(opened.folder);
            for token in opened.tokens {
                self.places.insert(token, Access::Closed);
            }
        }
        let commands = COMMANDS.iter().map(|folder| home.join(folder));
        for folder in commands.chain(reach.path.iter().cloned()) {
            let end = way(&folder).end;
            if self.of(&end) == Access::Closed && counts(&end, home, closed) {
                self.places.insert(end, Access::Read);
            }
            let links = directly_in(&folder).into_iter().map(|(_, link)| way(&link));
            // A link to a folder is no program: a home on `PATH` may have one to the person's work.
            let programs = links.filter(|way| !way.end.is_dir());
            for way in programs.chain([way(&folder)]) {
                for place in way.places() {
                    self.hold(place);
                }
            }
        }
        folders
    }
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
