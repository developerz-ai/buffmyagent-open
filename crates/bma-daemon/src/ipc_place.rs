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
    {
        let fits = |path: &Path| path.as_os_str().len() <= super::MAX_SOCKET_PATH;
        // Where the path leads decides, not how it was written: a command that comes through a link
        // looks where the daemon listens.
        let real = match runtime {
            Some(_) => usual.clone(),
            None => settled(state).join("daemon.sock"),
        };
        if !fits(&real) {
            return short(state);
        }
        if !fits(&usual) {
            return real;
        }
    }
    usual
}

/// One for each state directory. The usual place is one for each user: whose daemon listens there is
/// asked before anything else ([`super::ask_own`]).
#[cfg(unix)]
fn short(state: &Path) -> PathBuf {
    let uid = bma_shim::run_mode::own_uid();
    let name = state_mark(state);
    PathBuf::from(format!("/tmp/buffmyagent-{uid}/{name}.sock"))
}

/// What tells one state directory from another: the start of the SHA-256 of where its path leads. The
/// same by every path to it, and before it is made.
#[must_use]
pub fn state_mark(state: &Path) -> String {
    use sha2::Digest;
    let hash = sha2::Sha256::digest(settled(state).as_os_str().as_encoded_bytes());
    hash[..8].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `path` with the links followed in all of it that is there.
fn settled(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let there = path
        .ancestors()
        .find_map(|there| Some((there, there.canonicalize().ok()?)));
    let Some((there, real)) = there else {
        return path;
    };
    let rest = path.strip_prefix(there).unwrap_or(Path::new(""));
    real.components().chain(rest.components()).collect()
}
