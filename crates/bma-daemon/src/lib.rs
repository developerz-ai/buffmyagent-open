//! The helper daemon (`105/06`): one process, one tokio runtime, one [`EnrolmentCtx`] per org,
//! each with its own tunnel, keys, trust files, executors and capabilities.
//!
//! | Module | Holds |
//! |---|---|
//! | [`state`], [`keystore`], [`keyfile`], [`keys`], [`trust`] | Directories and modes, the three keys per enrolment, the trust files |
//! | [`enrolment`], [`install`] | One org live; writing a new one (`enroll`) and removing it (`unenroll`) |
//! | [`dispatch`], [`flight`], [`transfer`], [`changes`] | A node request end to end: decode, pause, 64 in flight, route, reply |
//! | [`exec`], [`gate`], [`facts`], [`mcp_body`], [`admit`] | The executor of `104` wired to local keys and local gates |
//! | [`hello`] | `hello` and `status` frames, `hello.result` |
//! | [`rest`], [`tokens`], [`net`] | The control plane's REST routes, the `bmh_` token, roots and links |
//! | [`sealed`], [`runs`] | Messages sealed to this helper; a run's token, held for its shim session only |
//! | [`ipc`], [`daemon`], [`harden`] | The local socket, the process, core dumps and the panic hook |
//! | [`control`] | The socket's `stop-all` and `resume`: the kill switch and the resume at the machine |
//!
//! The daemon binds no TCP or UDP listener: its only listener is the Unix socket of [`ipc`].

pub mod admit;
pub mod changes;
pub mod control;
pub mod daemon;
pub mod dispatch;
pub mod enrolment;
pub mod exec;
pub mod exec_stop;
mod exec_messages;
pub mod facts;
pub mod flight;
pub mod gate;
pub mod harden;
pub mod hello;
pub mod install;
pub mod ipc;
pub mod keyfile;
pub mod keys;
pub mod keystore;
pub mod mcp_body;
pub mod net;
mod paused;
pub mod rest;
pub mod runs;
pub mod sealed;
pub mod settings;
pub mod state;
pub mod stop;
pub mod tokens;
pub mod transfer;
pub mod trust;
pub mod tunnel;

pub use enrolment::{EnrolmentCtx, Options};
pub use net::Net;
pub use state::Layout;
