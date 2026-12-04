//! A database's Unix socket, opened only when it is what it claims to be (`105/07` step 1). The
//! sealed binding names it as `unix:<absolute path>`.
//!
//! | Check | Refused when |
//! |---|---|
//! | the text | not `unix:` and an absolute path, or a `.`/`..` component |
//! | the path | any component is a symlink (the path is not its own canonical form) |
//! | the file | `lstat` says symlink or anything but a socket |
//! | the open | `O_PATH | O_NOFOLLOW`, then `fstat` of the fd is another inode than `lstat` saw |
//! | the dial | Linux: through `/proc/self/fd/<fd>`, so the inode checked is the inode dialed |
//! | the owner | the file, or the process that answers (`SO_PEERCRED`), is neither root nor a database service account |
//! | after | `lstat` again: a file swapped in meanwhile is refused |
//!
//! A database service account is a local user named in [`SERVICE_USERS`], looked up in
//! `/etc/passwd` on this machine ([`service_uids`]). Any other user, the person included, could
//! have planted the socket (`/tmp` is world-writable): a socket of theirs is never trusted.
//!
//! Every refusal is `X_HELPER_PATH_REFUSED` with a fixed cause; the path is never echoed.

#[cfg(unix)]
use std::path::Path;
use std::path::{Component, PathBuf};

use bma_capability::Refusal;
use bma_types::Code;

/// The prefix of a socket binding host.
pub const UNIX_PREFIX: &str = "unix:";

fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::HelperPathRefused).with_cause(cause)
}

/// The path of a `unix:<absolute path>` binding host, or `None` when `host` is not one.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a `unix:` host whose path is relative or has `.` or `..`.
pub fn parse(host: &str) -> Result<Option<PathBuf>, Refusal> {
    let Some(text) = host.strip_prefix(UNIX_PREFIX) else {
        return Ok(None);
    };
    let path = PathBuf::from(text);
    // `Path::components` drops a `.`: the text is checked segment by segment too.
    let clean = path
        .components()
        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && text
            .split('/')
            .skip(1)
            .all(|segment| !matches!(segment, "" | "." | ".."));
    if !path.is_absolute() || !clean {
        return Err(refused("not an absolute socket path"));
    }
    Ok(Some(path))
}

/// The local accounts a database server runs as (Debian, Red Hat, Alpine, Homebrew's `_` form).
pub const SERVICE_USERS: &[&str] = &["postgres", "mysql", "_postgres", "_mysql"];

/// The uids of [`SERVICE_USERS`] in `passwd` (the text of `/etc/passwd`). Root is not listed:
/// it is always trusted.
#[must_use]
pub fn service_uids(passwd: &str) -> Vec<u32> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let uid = fields.nth(1)?.parse::<u32>().ok()?;
            SERVICE_USERS.contains(&name).then_some(uid)
        })
        .filter(|uid| *uid != 0)
        .collect()
}

/// The service uids of this machine: [`service_uids`] of `/etc/passwd`, none when it does not
/// read (then only root is trusted).
#[must_use]
pub fn system_service_uids() -> Vec<u32> {
    std::fs::read_to_string("/etc/passwd")
        .map(|text| service_uids(&text))
        .unwrap_or_default()
}

/// A socket dialed after every check of the module table, with the server's uid.
#[cfg(unix)]
#[derive(Debug)]
pub struct Opened {
    /// The connected stream.
    pub stream: std::os::unix::net::UnixStream,
    /// The uid of the process that answered.
    pub server_uid: u32,
}

/// Opens the socket at `path` per the module table, trusting root and this machine's
/// [`system_service_uids`].
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a failed check, `X_HOST_UNREACHABLE` when nothing answers.
#[cfg(unix)]
pub fn open(path: &Path) -> Result<Opened, Refusal> {
    open_trusting(path, &system_service_uids())
}

/// Opens the socket at `path` per the module table, trusting root and the uids in `services`.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a failed check, `X_HOST_UNREACHABLE` when nothing answers.
#[cfg(target_os = "linux")]
pub fn open_trusting(path: &Path, services: &[u32]) -> Result<Opened, Refusal> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;

    use rustix::fs::{Mode, OFlags};

    let canonical = std::fs::canonicalize(path).map_err(|_| refused("socket not found"))?;
    if canonical != path {
        return Err(refused("a component of the socket path is a symlink"));
    }
    let seen = std::fs::symlink_metadata(path).map_err(|_| refused("socket not found"))?;
    if !seen.file_type().is_socket() {
        return Err(refused("not a socket"));
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd =
        rustix::fs::open(path, flags, Mode::empty()).map_err(|_| refused("socket not found"))?;
    let held = rustix::fs::fstat(&fd).map_err(|_| refused("socket not found"))?;
    if held.st_dev != seen.dev() || held.st_ino != seen.ino() {
        return Err(refused("the socket changed while it was checked"));
    }
    let fd_path = format!("/proc/self/fd/{}", rustix::fd::AsRawFd::as_raw_fd(&fd));
    let stream = UnixStream::connect(fd_path)
        .map_err(|_| Refusal::from(Code::HostUnreachable).with_cause("unreachable"))?;
    let server_uid = rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| refused("the server's identity could not be read"))?
        .uid
        .as_raw();
    let trusted = |uid: u32| uid == 0 || services.contains(&uid);
    if !trusted(seen.uid()) || !trusted(server_uid) {
        return Err(refused(
            "the socket is owned by neither root nor a database service account",
        ));
    }
    let after = std::fs::symlink_metadata(path).map_err(|_| refused("socket not found"))?;
    if after.dev() != seen.dev() || after.ino() != seen.ino() {
        return Err(refused("the socket changed while it was checked"));
    }
    Ok(Opened { stream, server_uid })
}

/// Other Unix systems: no `/proc/self/fd` to dial the checked inode through, and no portable
/// peer credential here yet. Refused rather than checked by path alone.
///
/// # Errors
///
/// Always `X_HELPER_UNSUPPORTED`.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn open_trusting(_path: &Path, _services: &[u32]) -> Result<Opened, Refusal> {
    Err(Refusal::from(Code::HelperUnsupported).with_cause("unix sockets need Linux for now"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_accounts_are_read_by_name_and_nothing_else_counts() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\n\
            postgres:x:70:70::/var/lib/postgresql:/bin/sh\n\
            alice:x:1000:1000::/home/alice:/bin/sh\n\
            mysql:x:27:27::/var/lib/mysql:/sbin/nologin\n\
            postgresx:x:71:71::/:/bin/sh\n\
            # comment\n\
            broken\n\
            _postgres:*:216:216::/var/empty:/usr/bin/false\n";
        assert_eq!(service_uids(passwd), vec![70, 27, 216]);
        assert!(service_uids("").is_empty());
    }
}
