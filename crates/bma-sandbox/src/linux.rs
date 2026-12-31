//! [`enter`]: the rules on Linux, for this process and all it starts, for good. The kernel is
//! asked which Landlock it has, never its release: a distribution may bring a newer one to an
//! older kernel, or switch it off. [`crate::version`] says what each version leaves open.
//!
//! Landlock also keeps a process from reading another's memory, environment, open files and view
//! of the disk (`/proc/<pid>/mem`, `environ`, `fd`, `root`), and from changing what is mounted.

use std::os::fd::OwnedFd;
use std::path::Path;

use landlock::{
    ABI, Access as _, AccessFs, BitFlags, CompatLevel, Compatible, CreateRulesetError, PathBeneath,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
};

use rustix::fs::{CWD, FileType, OFlags, ResolveFlags, fstat, openat2};

use crate::filter::{Closing, programs};
use crate::mounts::{Mount, drives, parse};
use crate::rules::{Access, Rules};
use crate::version::{Open, Version};
use crate::walk::walk;
use crate::way::leads;
use crate::{Mode, Reach, Why};

fn abi(version: Version) -> ABI {
    match version {
        Version::One => ABI::V1,
        Version::Two => ABI::V2,
        Version::Three => ABI::V3,
        Version::Five => ABI::V5,
        Version::Six => ABI::V6,
        Version::Nine => ABI::V9,
    }
}

/// A set of every right `version` has; an error when this kernel's Landlock is older.
fn ruleset(version: Version) -> Result<RulesetCreated, RulesetError> {
    let mut set = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi(version)))?;
    if version >= Version::Six {
        set = set.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
    }
    set.create()
}

/// The newest version this kernel has, up to `most`.
fn newest(most: Version) -> Result<(Version, RulesetCreated), Why> {
    for version in Version::ALL.into_iter().filter(|each| *each <= most) {
        match ruleset(version) {
            Ok(set) => return Ok((version, set)),
            // The kernel said that it has this version, and then made no set of it. An older one
            // would leave more open than has to be.
            Err(RulesetError::CreateRuleset(CreateRulesetError::CreateRulesetCall { .. })) => {
                return Err(Why::Failed);
            }
            Err(_) => {}
        }
    }
    Err(Why::Kernel)
}

fn mounts() -> Result<Vec<Mount>, Why> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| Why::Failed)?;
    Ok(parse(&text))
}

fn closing(version: Version, socket: bool, mode: Mode) -> Closing {
    Closing {
        sockets: version < Version::Nine && !socket,
        emptying: version < Version::Three,
        network: mode == Mode::FsNonet,
    }
}

/// What `version` leaves open under the rules of `reach`.
///
/// # Errors
///
/// [`Why::EverySocket`] in a mode: whoever is behind one of them reads a file for the program, or
/// speaks to the network for it.
fn left_open(version: Version, reach: &Reach) -> Result<Vec<Open>, Why> {
    let open = version.open(reach.a_socket());
    if reach.mode != Mode::None && open.contains(&Open::Sockets) {
        return Err(Why::EverySocket);
    }
    Ok(open)
}

/// Looks whether the rules of `reach` can hold here, and what they would leave open. Nothing is
/// changed.
///
/// # Errors
///
/// Why they cannot hold.
pub fn check(reach: &Reach) -> Result<Vec<Open>, Why> {
    let open = left_open(tried()?, reach)?;
    Rules::new(reach, &mounts()?)?;
    Ok(open)
}

/// The version that holds here. The rules and every filter are tried, not looked up: by a thread that
/// closes all there is to itself, and ends.
fn tried() -> Result<Version, Why> {
    let (version, set) = newest(Version::Nine)?;
    let all = closing(version, false, Mode::FsNonet);
    let thread = std::thread::Builder::new().spawn(move || hold(set, all));
    let held = thread.map_err(|_| Why::Failed)?.join();
    held.map_err(|_| Why::Failed)??;
    Ok(version)
}

/// What this machine leaves open for a server that has no exception.
///
/// # Errors
///
/// Why nothing holds here.
pub fn here() -> Result<Vec<Open>, Why> {
    Ok(tried()?.open(false))
}

/// Whether this kernel can open one Unix socket and leave the others closed.
#[must_use]
pub fn sockets_one_by_one() -> bool {
    newest(Version::Nine).is_ok_and(|(version, _)| version >= Version::Nine)
}

/// Whether `path` lies on a drive of the Windows this Linux runs under, where the person has
/// another home.
#[must_use]
pub fn on_windows(path: &Path) -> bool {
    let path = leads(path);
    mounts().is_ok_and(|mounts| drives(&mounts).any(|drive| path.starts_with(drive)))
}

/// The rights of one grant, among those `version` has.
fn rights(version: Version, access: Access, folder: bool) -> BitFlags<AccessFs> {
    let abi = abi(version);
    let all = match access {
        Access::Closed => BitFlags::EMPTY,
        Access::Read => AccessFs::from_read(abi),
        // A socket is opened by its own exception alone, but for those in the server's own folders.
        Access::Write => AccessFs::from_all(abi) & !BitFlags::from(AccessFs::ResolveUnix),
        Access::Own => AccessFs::from_all(abi),
    };
    if folder {
        all
    } else {
        all & AccessFs::from_file(abi)
    }
}

/// The socket that lies at `path` itself. Never through a link: whoever replaced one would choose
/// what it is. And nothing but a socket: a grant for a folder opens every one in it.
fn socket_at(path: &Path) -> Option<OwnedFd> {
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let create = rustix::fs::Mode::empty();
    let fd = openat2(CWD, path, flags, create, ResolveFlags::NO_SYMLINKS).ok()?;
    let kind = FileType::from_raw_mode(fstat(&fd).ok()?.st_mode);
    (kind == FileType::Socket).then_some(fd)
}

/// Why the kernel did not take a filter: it takes none, or it had no memory for this one.
fn refused(error: &seccompiler::Error) -> Why {
    match error {
        seccompiler::Error::Prctl(error) | seccompiler::Error::Seccomp(error)
            if error.kind() == std::io::ErrorKind::OutOfMemory =>
        {
            Why::Failed
        }
        _ => Why::Filter,
    }
}

/// Puts this thread, and everything it starts, under `set` and the filter.
fn hold(set: RulesetCreated, closing: Closing) -> Result<(), Why> {
    let status = set.restrict_self().map_err(|_| Why::Failed)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(Why::Kernel);
    }
    for program in programs(closing)? {
        seccompiler::apply_filter(&program).map_err(|error| refused(&error))?;
    }
    Ok(())
}

/// Puts this process, and everything it starts, under the rules of `reach`. There is no way back.
/// Called while the process has one thread. Answers what stays open.
///
/// # Errors
///
/// Why they cannot hold. The process may be under a part of them then: end it, start nothing.
pub fn enter(reach: &Reach) -> Result<Vec<Open>, Why> {
    enter_as(reach, Version::Nine)
}

/// As [`enter`], with nothing a newer Landlock than `most` has: how an older kernel holds, tried
/// on a newer one.
///
/// # Errors
///
/// As [`enter`].
pub fn enter_as(reach: &Reach, most: Version) -> Result<Vec<Open>, Why> {
    let (version, mut set) = newest(most)?;
    let open = left_open(version, reach)?;
    let rules = Rules::new(reach, &mounts()?)?;
    walk(&rules, &mut |_, grant| {
        let rights = rights(version, grant.access, grant.folder);
        (&mut set)
            .add_rule(PathBeneath::new(grant.fd, rights))
            .map(|_| ())
            .map_err(|_| Why::Failed)
    })?;
    if version >= Version::Nine {
        for socket in reach.sockets() {
            // One that is not there yet stays closed until the next start.
            if let Some(fd) = socket_at(socket) {
                (&mut set)
                    .add_rule(PathBeneath::new(fd, AccessFs::ResolveUnix))
                    .map_err(|_| Why::Failed)?;
            }
        }
    }
    hold(set, closing(version, reach.a_socket(), reach.mode))?;
    Ok(open)
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
