//! The `binary` runner: a file on this machine, by absolute path and the sha256 of its bytes.
//!
//! A frame never names a program on its own (`105/11`): the file must sit under a directory the
//! person listed at this machine (`binary_dirs` of [`crate::local`]); none listed refuses the
//! runner. The file is opened once, its metadata and its bytes read from that one handle, and
//! it is hashed again right before every start.
//!
//! Residual race, stated: the trampoline executes the file by path, since without `unsafe`
//! there is no way to hand it the open handle. A process of the same user that swaps the file
//! between the hash and the `exec` (microseconds) runs its own bytes. The file must not be
//! writable by group or others, so only that user (who could run anything anyway) can do it.

use std::io::Read;
use std::path::{Path, PathBuf};

use bma_broker::Refusal;
use bma_proc::probe;
use bma_types::Code;
use sha2::{Digest, Sha256};

use super::{Ctx, Launch, Resolved, os_args};
use crate::pin::{Pin, Runner, package_version, unpinned};

/// The largest file hashed.
const FILE_MAX: u64 = 1024 * 1024 * 1024;

fn refused(cause: &'static str) -> Refusal {
    Refusal::from(Code::HelperPathRefused).with_cause(cause)
}

/// The canonical path of `path`, when it sits under a listed directory.
fn allowed(ctx: &Ctx<'_>, path: &str) -> Result<PathBuf, Refusal> {
    let canonical = std::fs::canonicalize(path).map_err(|_| refused("binary"))?;
    let listed = ctx
        .binary_dirs
        .iter()
        .filter_map(|dir| std::fs::canonicalize(dir).ok())
        .any(|dir| canonical.starts_with(dir));
    if !listed {
        return Err(refused("binary_not_listed"));
    }
    // Every directory down to the file's is owned by this user or root and writable by no one
    // else: otherwise another user could swap the file between its hash and its start.
    // The file itself is judged where it is hashed (`binary_owner`, `binary_writable`).
    let dir = canonical.parent().ok_or_else(|| refused("binary"))?;
    probe::trusted(dir).map_err(|_| refused("binary_dir"))?;
    Ok(canonical)
}

/// The file's owner may be trusted: this user, or root. A file another user owns could be
/// replaced by that user between its pin and its start.
#[must_use]
pub fn owner_ok(owner: u32, me: u32) -> bool {
    owner == me || owner == 0
}

/// `sha256:<hex>` of the file at `path`, read through one handle that is also checked to be a
/// regular file owned by this user or root that neither its group nor others may write (a group
/// write bit is refused whoever else is in the group).
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for anything else.
pub fn hash_file(path: &Path) -> Result<String, Refusal> {
    let file = std::fs::File::open(path).map_err(|_| refused("binary"))?;
    let meta = file.metadata().map_err(|_| refused("binary"))?;
    if !meta.is_file() || meta.len() > FILE_MAX {
        return Err(refused("binary"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !owner_ok(meta.uid(), rustix::process::getuid().as_raw()) {
            return Err(refused("binary_owner"));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(refused("binary_writable"));
        }
    }
    let mut hasher = Sha256::new();
    let mut reader = file.take(FILE_MAX);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buf).map_err(|_| refused("binary"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// The file's hash, name and path.
///
/// # Errors
///
/// `X_HELPER_PATH_REFUSED` for a relative path, a path outside the listed directories, or a
/// file that is not a plain file only its owner writes.
pub fn resolve(ctx: &Ctx<'_>, path: &str) -> Result<Resolved, Refusal> {
    let (path, _) = package_version(Runner::Binary, path, "")?;
    let canonical = allowed(ctx, &path)?;
    let integrity = hash_file(&canonical)?;
    let name = canonical
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Resolved {
        name,
        version: String::new(),
        integrity: integrity.clone(),
        integrities: vec![integrity],
        bins: vec![canonical.to_string_lossy().into_owned()],
        lock: String::new(),
    })
}

/// Hashes the pinned file again.
///
/// # Errors
///
/// `X_HELPER_MCP_UNPINNED` with cause `integrity_changed` when the bytes changed, the refusals of
/// [`resolve`] otherwise.
pub fn check(ctx: &Ctx<'_>, pin: &Pin) -> Result<PathBuf, Refusal> {
    let canonical = allowed(ctx, &pin.package)?;
    if hash_file(&canonical)? != pin.integrity.text() {
        tracing::warn!("a pinned stdio server binary changed: refused");
        return Err(unpinned("integrity_changed"));
    }
    Ok(canonical)
}

/// The pinned file, hashed again right before the start.
///
/// # Errors
///
/// As [`check`]; `X_HELPER_UNSUPPORTED` for a file that is not executable.
pub fn launch(ctx: &Ctx<'_>, pin: &Pin) -> Result<Launch, Refusal> {
    let canonical = check(ctx, pin)?;
    let program = probe::at(&canonical).map_err(Refusal::from)?;
    if program.path() != canonical {
        return Err(refused("binary"));
    }
    Ok(Launch {
        program,
        args: os_args(pin.args.iter().map(String::as_str)),
        container: None,
    })
}

#[cfg(test)]
mod tests {
    use super::owner_ok;

    #[test]
    fn only_this_user_or_root_may_own_a_pinned_binary() {
        assert!(owner_ok(1000, 1000));
        assert!(owner_ok(0, 1000));
        assert!(!owner_ok(1001, 1000));
        assert!(!owner_ok(65534, 1000));
    }
}
