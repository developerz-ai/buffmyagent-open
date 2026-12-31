//! [`Reach`]: the facts of one start, from the daemon to the trampoline. It travels as one
//! argument of the trampoline ([`Reach::to_arg`]); no message of the tunnel becomes one.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Mode, Why};

/// What the person allowed one server, at this machine.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exception {
    /// To read this file or folder.
    Read(PathBuf),
    /// To read and write it.
    Write(PathBuf),
    /// To speak to this Unix socket.
    Socket(PathBuf),
    /// To make sockets of its own, as full Chrome does. Where single sockets can be closed, its own
    /// folders are open for that anyway and this adds nothing; elsewhere it opens every socket.
    OwnSockets,
}

impl Exception {
    /// The place it opens; [`Exception::OwnSockets`] names none.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            Exception::Read(path) | Exception::Write(path) | Exception::Socket(path) => Some(path),
            Exception::OwnSockets => None,
        }
    }

    /// The same for the place `at`.
    #[must_use]
    pub fn at(&self, at: PathBuf) -> Self {
        match self {
            Exception::Read(_) => Exception::Read(at),
            Exception::Write(_) => Exception::Write(at),
            Exception::Socket(_) => Exception::Socket(at),
            Exception::OwnSockets => Exception::OwnSockets,
        }
    }
}

/// The facts of one start. Every path is absolute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// How close the program is kept, on top of what is closed to every one.
    pub mode: Mode,
    /// The person's home.
    pub home: PathBuf,
    /// The person's folder for sockets, `/run/user/<uid>`.
    pub runtime: Option<PathBuf>,
    /// What belongs to this server alone: its working directory and its private `HOME`.
    pub own: Vec<PathBuf>,
    /// What it runs from inside a closed folder: its installed files.
    pub program: Vec<PathBuf>,
    /// Never within reach, whatever an exception says: the helper's own folders and the
    /// workspaces of other jobs.
    pub closed: Vec<PathBuf>,
    /// Those of `closed` that hold keys: looked through for a second name.
    pub keys: Vec<PathBuf>,
    /// The folders on the person's `PATH`: read, never written.
    pub path: Vec<PathBuf>,
    /// What the person allowed this server. Each names where it lies itself: one with a link in its
    /// way opens nothing, or whoever replaces that link would choose what it opens.
    pub exceptions: Vec<Exception>,
}

/// [`Reach`] as it travels. Private: nothing but [`Reach::from_arg`] reads one.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    mode: Mode,
    home: PathBuf,
    runtime: Option<PathBuf>,
    own: Vec<PathBuf>,
    program: Vec<PathBuf>,
    closed: Vec<PathBuf>,
    keys: Vec<PathBuf>,
    path: Vec<PathBuf>,
    exceptions: Vec<Exception>,
}

impl Reach {
    /// The trampoline's argument.
    ///
    /// # Errors
    ///
    /// [`Why::Place`] for a path that is not UTF-8.
    pub fn to_arg(&self) -> Result<String, Why> {
        let this = self.clone();
        serde_json::to_string(&Wire {
            mode: this.mode,
            home: this.home,
            runtime: this.runtime,
            own: this.own,
            program: this.program,
            closed: this.closed,
            keys: this.keys,
            path: this.path,
            exceptions: this.exceptions,
        })
        .map_err(|_| Why::Place)
    }

    /// Reads [`Reach::to_arg`] back; `None` for anything else, a relative path included.
    #[must_use]
    pub fn from_arg(arg: &OsStr) -> Option<Self> {
        let wire: Wire = serde_json::from_str(arg.to_str()?).ok()?;
        let reach = Self {
            mode: wire.mode,
            home: wire.home,
            runtime: wire.runtime,
            own: wire.own,
            program: wire.program,
            closed: wire.closed,
            keys: wire.keys,
            path: wire.path,
            exceptions: wire.exceptions,
        };
        reach.absolute().then_some(reach)
    }

    fn absolute(&self) -> bool {
        std::iter::once(&self.home)
            .chain(&self.runtime)
            .chain(&self.own)
            .chain(&self.program)
            .chain(&self.closed)
            .chain(&self.keys)
            .chain(&self.path)
            .map(PathBuf::as_path)
            .chain(self.exceptions.iter().filter_map(Exception::path))
            .all(Path::is_absolute)
    }

    /// The sockets the person allowed.
    pub fn sockets(&self) -> impl Iterator<Item = &PathBuf> {
        self.exceptions.iter().filter_map(|each| match each {
            Exception::Socket(path) => Some(path),
            Exception::Read(_) | Exception::Write(_) | Exception::OwnSockets => None,
        })
    }

    /// Whether the person allowed it any socket.
    #[must_use]
    pub fn a_socket(&self) -> bool {
        self.exceptions
            .iter()
            .any(|each| matches!(each, Exception::Socket(_) | Exception::OwnSockets))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn reach() -> Reach {
        Reach {
            mode: Mode::Fs,
            home: "/home/ana".into(),
            runtime: Some("/run/user/1000".into()),
            own: vec!["/s/work".into()],
            program: vec!["/s/installs/x".into()],
            closed: vec!["/s".into()],
            keys: vec!["/s/keys".into()],
            path: vec!["/usr/bin".into()],
            exceptions: vec![Exception::Read("/home/ana/.aws".into())],
        }
    }

    #[test]
    fn it_travels_as_one_argument() {
        let arg = reach().to_arg().unwrap();
        assert_eq!(Reach::from_arg(OsStr::new(&arg)), Some(reach()));
    }

    #[test]
    fn a_relative_path_or_another_shape_is_none() {
        let mut relative = reach();
        relative.exceptions = vec![Exception::Write("code".into())];
        for arg in [relative.to_arg().unwrap(), "{}".into(), "off".into()] {
            assert_eq!(Reach::from_arg(OsStr::new(&arg)), None, "{arg}");
        }
    }
}
