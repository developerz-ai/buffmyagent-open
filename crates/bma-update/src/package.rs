//! A helper that a package manager installed: its files are the package's, so it never replaces
//! itself.

use std::fs;
use std::path::Path;

/// The package that owns the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// Debian, Ubuntu.
    Deb,
    /// Fedora, RHEL, openSUSE.
    Rpm,
}

impl Package {
    /// The package that installed `exe`. Each package brings `share/buffmyagent/package` beside its
    /// `bin`, one word (`packaging/nfpm.yaml`).
    #[must_use]
    pub fn of(exe: &Path) -> Option<Self> {
        let prefix = exe.parent()?.parent()?;
        let word = fs::read_to_string(prefix.join("share/buffmyagent/package")).ok()?;
        match word.trim() {
            "deb" => Some(Self::Deb),
            "rpm" => Some(Self::Rpm),
            _ => None,
        }
    }

    /// What installs a newer package file, once it was downloaded.
    #[must_use]
    pub const fn update_command(self) -> &'static str {
        match self {
            Self::Deb => "sudo apt install ./<the .deb file>",
            Self::Rpm => "sudo dnf install ./<the .rpm file>",
        }
    }

    /// What removes the package.
    #[must_use]
    pub const fn remove_command(self) -> &'static str {
        match self {
            Self::Deb => "sudo apt remove buffmyagent",
            Self::Rpm => "sudo dnf remove buffmyagent",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_beside_bin_says_which_package() {
        let prefix = tempfile::tempdir().unwrap();
        let exe = prefix.path().join("bin/buffmyagent");
        assert_eq!(Package::of(&exe), None);
        let share = prefix.path().join("share/buffmyagent");
        fs::create_dir_all(&share).unwrap();
        fs::write(share.join("package"), "deb\n").unwrap();
        assert_eq!(Package::of(&exe), Some(Package::Deb));
        fs::write(share.join("package"), "rpm\n").unwrap();
        assert_eq!(Package::of(&exe), Some(Package::Rpm));
    }
}
