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
    /// A folder with keys could not be looked through to its end.
    Unread(PathBuf),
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
            Why::Unread(_) => "unread",
        }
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
                "{} has a second name on this disk (a hard link), so closing its folder does not close it",
                path.display()
            ),
            Why::Unread(path) => write!(f, "{} could not be looked through", path.display()),
        }
    }
}
