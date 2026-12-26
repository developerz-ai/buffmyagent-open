//! The versions of Landlock, and what each leaves open ([`Open`]).
//!
//! Each version of the kernel's Landlock can hold more than the one before. Every one of them
//! holds what matters most, that a key cannot be read, so an older one is used for all it has.
//! What it lacks is closed another way, or it is named to the person, who agrees once.
//!
//! | Since | Landlock | New in it | Without it |
//! |---|---|---|---|
//! | Linux 5.13 | 1 | reading, writing, making, removing | nothing holds: [`crate::Why::Kernel`] |
//! | 5.19 | 2 | a move from one folder to another can be allowed | every such move is refused, and programs copy instead |
//! | 6.2 | 3 | cutting a file to nothing | the filter refuses the calls that do it to a file not open for writing |
//! | 6.10 | 5 | commands to devices | only the devices in [`crate::places::DEVICES`] are open at all |
//! | 6.12 | 6 | signals, and sockets with a name of their own | [`Open::Signals`]; the filter closes the sockets |
//! | 7.1 | 9 | sockets by their path | the filter closes every one, or the person opens every one: [`Open::Sockets`] |

use serde::{Deserialize, Serialize};

/// What a program under the rules can do all the same. Shown before the person agrees to it and
/// each time `status` is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Open {
    /// It may end or pause the person's other programs.
    Signals,
    /// It was allowed one Unix socket, and the kernel cannot close the others one by one.
    /// Whoever reaches the session bus can have the service manager read a key: this program
    /// counts as not protected.
    Sockets,
}

/// The sentence the person reads. It says what can happen, not which kernel is missing what.
impl std::fmt::Display for Open {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Open::Signals => "a server you start could end another program of yours",
            Open::Sockets => {
                "this server reaches every socket on this machine: the agent that holds your keys, Docker's and your session's too. Through them it can read what is closed to it"
            }
        })
    }
}

/// A version of Landlock that changes something here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    /// Linux 5.13.
    One = 1,
    /// Linux 5.19.
    Two = 2,
    /// Linux 6.2.
    Three = 3,
    /// Linux 6.10.
    Five = 5,
    /// Linux 6.12.
    Six = 6,
    /// Linux 7.1.
    Nine = 9,
}

impl Version {
    /// All of them, the newest first.
    pub const ALL: [Version; 6] = [
        Version::Nine,
        Version::Six,
        Version::Five,
        Version::Three,
        Version::Two,
        Version::One,
    ];

    /// What stays open under it; `socket` when the person allowed one.
    #[must_use]
    pub fn open(self, socket: bool) -> Vec<Open> {
        let mut open = Vec::new();
        if self < Version::Six {
            open.push(Open::Signals);
        }
        if socket && self < Version::Nine {
            open.push(Open::Sockets);
        }
        open
    }
}
