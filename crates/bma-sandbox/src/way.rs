//! The links in the way of a path and where it ends, followed name by name: one walk for every Unix.
//! `Path::canonicalize` answers only for what is there, and a link to the socket of a daemon that
//! does not run leads to that socket all the same.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

/// The most links followed on one way, as many as the kernel follows.
const LINKS: usize = 40;

/// How a path is reached.
// The links are for the rules, which only Linux has so far.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Way {
    /// Every link that stands in it, in the order they are met. Whoever replaces one decides what
    /// the path leads to.
    pub(crate) links: Vec<PathBuf>,
    /// Where it ends, also while nothing is there: so that is closed before it is made.
    pub(crate) end: PathBuf,
}

#[cfg(target_os = "linux")]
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn every_link_on_the_way_is_named_and_where_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join("dots/ssh")).unwrap();
        std::fs::create_dir_all(home.join("real")).unwrap();
        for (link, to) in [
            (".ssh", "dots/ssh"),
            // Two links in a row, and one that is a folder on the way.
            (".bashrc", "dots/bashrc"),
            ("dots/bashrc", "../real/bashrc"),
            (".inputrc", "dots/bash/inputrc"),
            ("dots/bash", "../real"),
            // Round in a circle.
            ("one", "two"),
            ("two", "one"),
        ] {
            symlink(to, home.join(link)).unwrap();
        }
        // Nothing is there yet: a disk that is not plugged in.
        symlink(home.join("usb/keys"), home.join(".gnupg")).unwrap();
        for (path, links, end) in [
            (".ssh/id", vec![".ssh"], "dots/ssh/id"),
            (".bashrc", vec![".bashrc", "dots/bashrc"], "real/bashrc"),
            (".inputrc", vec![".inputrc", "dots/bash"], "real/inputrc"),
            (".gnupg", vec![".gnupg"], "usb/keys"),
            (".aws/x", vec![], ".aws/x"),
            ("dots/../.aws", vec![], ".aws"),
        ] {
            let links = links.into_iter().map(|link| home.join(link)).collect();
            let end = home.join(end);
            assert_eq!(way(&home.join(path)), Way { links, end }, "{path}");
        }
        assert_eq!(way(&home.join("one")).links.len(), 2);
        assert_eq!(leads(&home.join(".ssh/id")), home.join("dots/ssh/id"));
        assert_eq!(leads(&home.join(".gnupg")), home.join("usb/keys"));
    }
}
