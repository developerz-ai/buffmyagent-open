//! What a local server may reach (`105/12`). `bma-mcphost` starts every one that runs as a program
//! of this machine under these rules.
//!
//! Such a server is a program somebody else wrote, running with all the rights of the person. A
//! fixed set is out of its reach, whether or not a sandbox was asked for: the helper's own files,
//! every hidden place of the home but the folders with programs, the person's keys and signed-in
//! sessions wherever they lie, their terminals, other programs' temporary files, and the programs
//! that would read a key on its behalf (the session bus, the service manager, container engines,
//! key agents). What the person's session starts by itself (shell profiles, user units, autostart,
//! the folders on `PATH`) it never writes: a line in `.bashrc` runs later, with no rule over it.
//!
//! | Item | Module |
//! |---|---|
//! | [`Reach`]: the facts of this machine and the person's exceptions | [`reach`] |
//! | the places closed under a home, and the folders with programs opened there | [`places`], `opened` |
//! | the rules, by path, with links and second mounts followed | `rules`, `home`, `links`, `mounts` |
//! | [`enter`]: puts this process, and all it starts, under them for good | `linux`, `walk`, `filter` |
//! | [`Open`]: what each version of Landlock leaves open | [`version`] |
//! | [`Mode`]: how close a program is kept on top, when that was asked for | [`mode`], `kept` |
//!
//! On Linux it takes Landlock for files, with every right the running kernel has, and a filter for
//! system calls for what Landlock cannot do or this kernel's cannot yet. What stays open even so
//! is [`Open`], for the person to agree to. No Landlock at all is [`Why`], never a quiet start
//! without it. A [`Mode`] takes the same two, and there is no agreeing to go without one that was
//! asked for.
//!
//! What no kernel holds: that a program changes the rights or the dates of a file it cannot read,
//! or learns that it exists. What is not covered: a copy of a key somewhere else, shared memory
//! that another program leaves under a name in `/dev/shm`, a program that listens on the machine's
//! network and hands out keys to whoever asks, and what the person runs later from a folder the
//! server may write, a project for one.

mod capability;
#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod home;
#[cfg(target_os = "linux")]
mod kept;
#[cfg(target_os = "linux")]
mod links;
#[cfg(target_os = "linux")]
mod linux;
pub mod mode;
#[cfg(target_os = "linux")]
mod mounts;
#[cfg(target_os = "linux")]
mod opened;
pub mod places;
pub mod reach;
#[cfg(target_os = "linux")]
mod rules;
pub mod version;
#[cfg(target_os = "linux")]
mod walk;
#[cfg(unix)]
mod way;
mod why;

pub use capability::CAPABILITY;
#[cfg(target_os = "linux")]
pub use linux::{check, enter, enter_as, here, on_windows, sockets_one_by_one};
pub use mode::Mode;
pub use reach::{Exception, Reach};
pub use version::Open;
#[cfg(unix)]
pub use way::leads;
pub use why::Why;

/// Puts this process under the rules: not on this system yet.
///
/// # Errors
///
/// Always [`Why::System`].
#[cfg(not(target_os = "linux"))]
pub fn enter(_reach: &Reach) -> Result<Vec<Open>, Why> {
    Err(Why::System)
}

/// Looks whether the rules can hold here: not on this system yet.
///
/// # Errors
///
/// Always [`Why::System`].
#[cfg(not(target_os = "linux"))]
pub fn check(_reach: &Reach) -> Result<Vec<Open>, Why> {
    Err(Why::System)
}

/// What this machine leaves open: not known on this system yet.
///
/// # Errors
///
/// Always [`Why::System`].
#[cfg(not(target_os = "linux"))]
pub fn here() -> Result<Vec<Open>, Why> {
    Err(Why::System)
}

/// Where `path` leads, with every link in its way followed; `path` itself while nothing is there.
#[cfg(not(unix))]
#[must_use]
pub fn leads(path: &std::path::Path) -> std::path::PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

/// Whether `path` lies on a drive of the Windows this Linux runs under: this is no Linux.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn on_windows(_path: &std::path::Path) -> bool {
    false
}

/// Whether this system can open one Unix socket and leave the others closed: not yet.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn sockets_one_by_one() -> bool {
    false
}

/// The modes that hold on this machine, the closest last; none where nothing holds.
#[must_use]
pub fn modes() -> Vec<Mode> {
    here().map_or_else(|_| Vec::new(), |_| vec![Mode::Fs, Mode::FsNonet])
}
