//! Kill switch, local logs, doctor and report (`105/14`).
//!
//! | Module | Holds |
//! |---|---|
//! | [`order`], [`kill`] | `kill { scope, pause, reason, by }`: pause, then `Host::stop(Kill)`, bounded at 5 s, answered with counts per capability, survivors included |
//! | [`counters`] | the six named counters of the answer the app reads (`runs_stopped`, `exec_cancelled`, …) |
//! | [`log`], [`log_file`], [`log_writer`], [`redact`] | the `tracing` layer: JSON lines, one file set per enrolment, 10 MiB by 5, mode 0600, field rules before anything is written; written by a thread of its own behind a bounded queue (a full queue drops and counts) |
//! | [`log_read`] | `buffmyagent logs`: the tail, and `--follow` on inotify |
//! | [`doctor`] | the checks this slice adds to `buffmyagent doctor` |
//! | [`report`], [`tar`] | `buffmyagent report`: a local archive of logs and doctor's lines, read back through the rules |
//!
//! No crash reporter: the daemon's panic hook writes one local line with the place of the panic
//! (`bma_daemon::harden`), never memory. Nothing in this crate uploads anything.

pub mod counters;
pub mod doctor;
pub mod kill;
pub mod log;
pub mod log_file;
pub mod log_read;
pub mod log_writer;
pub mod order;
pub mod redact;
pub mod report;
pub mod tar;

pub use kill::{KILL_BOUND, Kill, KillCapability};
pub use log::FileLogs;
pub use log_writer::LogFlush;
pub use order::{MAX_RUNS, Order, Target};

bma_capability::register!("bma-control", ["kill"], |_scope| {
    Ok(kill::KillCapability::new() as ::std::sync::Arc<dyn bma_capability::Capability>)
});
