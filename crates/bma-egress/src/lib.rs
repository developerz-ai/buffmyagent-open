//! Helper egress mode (`105/18`): the three switches only a person at this PC can set, and what
//! the daemon asks of them on every call. It registers no message type: no tunnel message writes
//! a mark, a grant or a count, and a test of the binary sends every registered type to prove it.
//!
//! | Module | File in the enrolment's directory | Written by |
//! |---|---|---|
//! | [`LocalMarks`], [`local`] | `local.json`: connections on the person's own network, each with its exact hosts, the no-TLS tick | `buffmyagent local add|remove` |
//! | [`Grants`], [`grants`] | `grants.json`: the team switch per connection, off by default | `buffmyagent egress grants on|off` |
//! | [`activity`] | `activity.json`: calls and bytes per connection and host, 24 hours and 30 days | the daemon, after a call ran |
//! | [`Owner`] | read from `enrolment.json`'s `owner`, else the first active pairing pin in `pins.json` | enrolment |
//!
//! The daemon's hooks are [`hook::admit_request`] (before the executor), [`hook::local_dial`]
//! (which executor) and [`activity::record`] (after, on the blocking pool). Files are written by atomic rename, mode 0600, each edit
//! under `<file>.lock`, and a file that does not read never grants or marks anything.

pub mod activity;
pub mod admit;
pub mod grants;
pub mod hook;
pub mod local;
mod marks;
mod owner;
mod store;

pub use admit::{Call, admit, admit_owner};
pub use grants::{GRANTS_FILE, Grants};
pub use marks::{LOCAL_FILE, Loaded, LocalMarks, Marked};
pub use owner::{Owner, PINS_FILE};
pub use store::{WriteError, host_text};

bma_capability::unsupported!("bma-egress", []);
