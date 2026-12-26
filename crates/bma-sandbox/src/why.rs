//! Why the rules cannot hold ([`Why`]).

use std::path::PathBuf;

use bma_types::Code;

/// Why the rules cannot hold here. The program is not started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// No rules on this operating system yet.
    System,
    /// The kernel has no Landlock, or it is switched off.
    Kernel,
    /// The filter for system calls could not be set.
    Filter,
    /// The home, or a folder of the helper's, is not an absolute path that can be named.
    Place,
    /// A key has a second name on this disk (a hard link), which the rules cannot see.
    SecondName(PathBuf),
    /// A folder with keys, or one that a link in there leads to, could not be looked through.
    Unread {
        /// Which one.
        folder: PathBuf,
        /// The link among the keys that leads there.
        link: Option<PathBuf>,
        /// It has too many files; else it cannot be read.
        full: bool,
    },
}

impl Why {
    /// The refusal's code.
    #[must_use]
    pub fn code(&self) -> Code {
        Code::HelperSandboxUnavailable
    }

    /// The refusal's cause, which leaves this machine: it names no path.
    #[must_use]
    pub fn cause(&self) -> &'static str {
        match self {
            Why::System => "system",
            Why::Kernel => "kernel",
            Why::Filter => "filter",
            Why::Place => "place",
            Why::SecondName(_) => "second_name",
            Why::Unread { .. } => "unread",
        }
    }

    /// Something in the person's own folders stands in the way, and this system could hold the
    /// rules: they can put that right, and there is nothing to agree to.
    #[must_use]
    pub fn is_a_place(&self) -> bool {
        matches!(self, Why::Place | Why::SecondName(_) | Why::Unread { .. })
    }
}

/// What to tell the person at this machine, paths included.
impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Why::System => f.write_str("this system has no such protection yet"),
            Why::Kernel => f.write_str(
                "the Linux of this machine cannot keep a program away from your files, or was told not to (Landlock)",
            ),
            Why::Filter => f.write_str("the kernel refused the filter for system calls"),
            Why::Place => f.write_str("the home folder or the helper's own is not known"),
            Why::SecondName(path) => write!(
                f,
                "{0} has a second name on this disk (a hard link), so closing its folder does not close it. Remove the other name: find ~ -xdev -samefile {0}",
                path.display()
            ),
            Why::Unread { folder, link, full } => {
                let folder = folder.display();
                if let Some(link) = link {
                    write!(f, "{} leads to {folder}, and that", link.display())?;
                } else {
                    write!(f, "{folder}")?;
                }
                f.write_str(match (full, link) {
                    (true, _) => " has too many files to look through",
                    // It, or something in it.
                    (false, Some(_)) => " cannot be looked through",
                    (false, None) => " cannot be read",
                })?;
                f.write_str(". The helper looks there for other ways to your keys. ")?;
                if link.is_some() {
                    write!(
                        f,
                        "Take the link out, or open that place to the server that may read it: buffmyagent stdio reach allow <connection> {folder}"
                    )
                } else {
                    f.write_str("Move what is no key out of there, or make it readable to you")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_person_reads_which_folder_it_was_and_what_they_can_do() {
        let unread = |link: Option<&str>, full| Why::Unread {
            folder: "/mnt/company".into(),
            link: link.map(Into::into),
            full,
        };
        let linked = unread(Some("/home/ana/.ssh/work"), true).to_string();
        assert_eq!(
            linked,
            "/home/ana/.ssh/work leads to /mnt/company, and that has too many files to look through. \
             The helper looks there for other ways to your keys. Take the link out, or open that \
             place to the server that may read it: buffmyagent stdio reach allow <connection> \
             /mnt/company"
        );
        let inside = unread(Some("/home/ana/.ssh/work"), false).to_string();
        assert!(
            inside.contains("/mnt/company, and that cannot be looked through."),
            "{inside}"
        );
        let own = unread(None, false).to_string();
        assert!(own.starts_with("/mnt/company cannot be read."), "{own}");
        assert!(!own.contains("reach allow"), "{own}");
        let second = Why::SecondName("/home/ana/.ssh/id".into());
        assert!(second.to_string().ends_with("-samefile /home/ana/.ssh/id"));
        // What leaves this machine names none of it.
        assert_eq!(unread(None, true).cause(), "unread");
        assert!(second.is_a_place() && !Why::Kernel.is_a_place());
    }
}
