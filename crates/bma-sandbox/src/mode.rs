//! [`Mode`]: how close a program is kept when that was asked for, on top of what is closed to every
//! one. In a mode the disk is closed but for what is named: the system and the programs to read
//! ([`SYSTEM`], and the folders with programs in the home), the program's own folders and the places
//! the person opened to it.

use serde::{Deserialize, Serialize};

/// How close a program is kept. Each one closes all that the one before it does.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// What is closed to every program, and nothing more.
    #[default]
    None,
    /// It reads the system and the programs, and writes in its own folders alone. The network stays
    /// open.
    Fs,
    /// The same, and no network.
    FsNonet,
}

impl Mode {
    /// All of them, the closest last.
    pub const ALL: [Mode; 3] = [Mode::None, Mode::Fs, Mode::FsNonet];

    /// Its name, in a message and on the command line.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Mode::None => "none",
            Mode::Fs => "fs",
            Mode::FsNonet => "fs_nonet",
        }
    }

    /// The mode of that name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.name() == name)
    }
}

/// What a program in a mode reads of the system. Every other place outside the home is closed, one
/// nobody thought of too: a second disk, a shared folder, what a service leaves in `/run` or `/var`.
pub const SYSTEM: &[&str] = &[
    "/bin",
    "/etc",
    "/gnu/store",
    // Homebrew, without its `var` and the rest of its `etc`: the data and the settings of services.
    "/home/linuxbrew/.linuxbrew/Cellar",
    "/home/linuxbrew/.linuxbrew/bin",
    "/home/linuxbrew/.linuxbrew/etc/ca-certificates",
    "/home/linuxbrew/.linuxbrew/etc/openssl@3/cert.pem",
    "/home/linuxbrew/.linuxbrew/etc/openssl@3/certs",
    "/home/linuxbrew/.linuxbrew/etc/openssl@3/openssl.cnf",
    "/home/linuxbrew/.linuxbrew/include",
    "/home/linuxbrew/.linuxbrew/lib",
    "/home/linuxbrew/.linuxbrew/libexec",
    "/home/linuxbrew/.linuxbrew/opt",
    "/home/linuxbrew/.linuxbrew/sbin",
    "/home/linuxbrew/.linuxbrew/share",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/nix",
    "/opt",
    "/proc",
    "/sbin",
    "/snap",
    "/sys",
    "/usr",
    "/var/lib/ca-certificates",
    // The servers for names. The file is written anew when the network changes, so its folder is
    // read, wherever a system keeps it.
    "/etc/resolv.conf",
    "/run/NetworkManager",
    "/run/resolvconf",
    "/run/systemd/resolve",
];

/// Memory that programs share under a name. Open without a mode ([`crate::places::DEVICES`]); in one
/// it is a place outside the program's own folders like any other.
pub const SHARED_MEMORY: &str = "/dev/shm";

#[cfg(all(test, target_os = "linux"))]
#[path = "mode_tests.rs"]
mod tests;
