//! Helper egress mode (`105/18`): the switches a person sets at this PC, and what the daemon asks
//! of them on every call. It registers no message type: no tunnel message writes a mark, a grant
//! or a count, and a test of the binary sends every registered type to prove it.
//!
//! | Module | File in the enrolment's directory | Written by |
//! |---|---|---|
//! | [`LocalMarks`], [`local`] | `local.json`, sealed: connections on the person's own network, each with its exact hosts, the no-TLS tick | `buffmyagent local add|remove` |
//! | [`Grants`], [`grants`] | `grants.json`, sealed: the team switch per connection, off by default | `buffmyagent egress grants on|off` |
//! | [`activity`] | `activity.json`: calls and bytes per connection and host, 24 hours and 30 days (advice, not sealed) | the daemon, after a call ran |
//! | [`Owner`] | read from `enrolment.json`'s `owner`, else the first active pairing pin in `pins.json`, both read without their MAC | enrolment |
//!
//! What "set at this PC" means, exactly: the commands ask the person on the controlling terminal
//! (`bma-cli`'s `cmd::confirm`), and the two files are sealed under the enrolment's MAC key with
//! their bytes anchored in `consumed.redb` ([`seal`]), so a process that cannot read that key
//! cannot forge or roll them back, and a file that does not verify marks and grants nothing. Not
//! stopped: a process of this user that can read the key (always so with the `keys.bin`
//! fallback), a helper run until the `105/12` sandbox denies runs the config directory, and a
//! program that answers the terminal question through a pseudo-terminal. The owner is read
//! without the MAC: a process that can write `pins.json` can name another owner.
//!
//! The daemon's hooks are [`hook::admit_request`] (before the executor), [`hook::local_dial`]
//! (which executor) and [`activity::record`] (after, on the blocking pool). Files are written by
//! atomic rename, mode 0600, each edit under `<file>.lock`.

pub mod activity;
pub mod admit;
pub mod grants;
pub mod hook;
pub mod local;
mod marks;
mod owner;
pub mod seal;
mod store;

pub use admit::{Call, admit, admit_owner};
pub use grants::{GRANTS_FILE, Grants};
pub use marks::{LOCAL_FILE, Loaded, LocalMarks, Marked};
pub use owner::{Owner, PINS_FILE};
pub use store::{WriteError, host_text};

bma_capability::unsupported!("bma-egress", []);
