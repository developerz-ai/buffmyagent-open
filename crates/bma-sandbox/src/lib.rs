//! What a program the helper starts may reach (`105/12`). Not switched on yet: no start asks for
//! these rules.
//!
//! Every local server is a program somebody else wrote, running with all the rights of the
//! person. A fixed set is out of its reach, whether or not a sandbox was asked for: the helper's
//! own files, the person's keys and signed-in sessions, and the programs that would read them on
//! its behalf (the session bus, the service manager, container engines, key agents). What the
//! person's session starts by itself (shell profiles, user units, autostart, the folders on
//! `PATH`) it may read and never write: a line in `.bashrc` runs later, with no rule over it.
//!
//! | Item | Module |
//! |---|---|
//! | [`Reach`]: the facts of this machine and the person's exceptions | [`reach`] |
//! | the places closed under a home | [`places`] |
//! | the rules, by path, with links and second mounts followed | `rules`, `links`, `mounts` |
//! | [`enter`]: puts this process, and all it starts, under them for good | `linux`, `walk`, `filter` |
//! | [`Open`]: what each version of Landlock leaves open | [`version`] |
//!
//! On Linux it takes Landlock for files, with every right the running kernel has, and a filter for
//! system calls for what Landlock cannot do or this kernel's cannot yet. What stays open even so
//! is [`Open`], for the person to agree to. No Landlock at all is [`Why`], never a quiet start
//! without it.
//!
//! What no kernel holds: that a program changes the rights or the dates of a file it cannot read,
//! or learns that it exists. What is not covered: a copy of a key somewhere else, shared memory
//! that another program leaves under a name in `/dev/shm`, a program that listens on the machine's
//! network and hands out keys to whoever asks, and what the person runs later from a folder the
//! server may write, a project for one.

#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod links;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod mounts;
pub mod places;
pub mod reach;
#[cfg(target_os = "linux")]
mod rules;
pub mod version;
#[cfg(target_os = "linux")]
mod walk;
mod why;

#[cfg(target_os = "linux")]
pub use linux::{check, enter, enter_as};
pub use reach::{Exception, Reach};
pub use version::Open;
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

bma_capability::unsupported!("bma-sandbox", []);
