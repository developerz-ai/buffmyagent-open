//! Where the daemon's socket lies when nobody names a place. The daemon and every command ask
//! [`default_socket`], so they look in one place.
//!
//! | The path that every helper used so far | The socket |
//! |---|---|
//! | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock`, or `<state>/daemon.sock` without the variable, is short enough | lies there |
//! | is longer than a socket's path may be, so that no daemon ever listened there | `/tmp/buffmyagent-<uid>/<name>.sock`, `<name>` from the state directory's path |
//!
//! `/tmp` and not the temporary folder of the environment: that one differs between a terminal, a
//! service and a remote session, and then a command looks where no daemon listens. Everybody may
//! write in `/tmp`, so the folder in it is made for this user alone (0700), and the daemon and the
//! commands refuse one that is a link or another user's.

use std::path::{Path, PathBuf};

/// The daemon's socket for a state directory, with `XDG_RUNTIME_DIR` as `runtime` when it is set.
#[must_use]
pub fn default_socket(runtime: Option<&Path>, state: &Path) -> PathBuf {
    let usual = match runtime {
        Some(runtime) => runtime.join("buffmyagent/daemon.sock"),
        None => state.join("daemon.sock"),
    };
    #[cfg(unix)]
    if usual.as_os_str().len() > super::MAX_SOCKET_PATH {
        return short(state);
    }
    usual
}

/// One for each state directory, so that a command never asks the daemon of another one.
#[cfg(unix)]
fn short(state: &Path) -> PathBuf {
    use sha2::Digest;
    let state = std::path::absolute(state).unwrap_or_else(|_| state.to_owned());
    let hash = sha2::Sha256::digest(state.as_os_str().as_encoded_bytes());
    let name: String = hash[..8].iter().map(|byte| format!("{byte:02x}")).collect();
    let uid = bma_shim::run_mode::own_uid();
    PathBuf::from(format!("/tmp/buffmyagent-{uid}/{name}.sock"))
}
