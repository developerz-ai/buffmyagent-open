//! One module per top-level command, and four shared helpers (`common`, `origin`, `printable`, `prompt`).

pub mod approvers;
pub mod common;
pub mod confirm;
pub mod db;
pub mod doctor;
pub mod egress;
pub mod enroll;
pub mod fingerprint;
pub mod gates;
pub mod local;
pub mod logs;
pub mod mcp;
pub mod origin;
pub mod printable;
pub mod prompt;
pub mod report;
pub mod resume;
pub mod run;
pub mod self_test;
pub mod status;
pub mod stdio;
pub mod stdio_args;
pub mod stop_all;
pub mod unenroll;
pub mod version;
pub mod workspace;
