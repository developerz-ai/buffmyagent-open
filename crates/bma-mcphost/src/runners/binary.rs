//! The `binary` runner: a file on this machine, by absolute path and the sha256 of its bytes.
//!
//! A frame never names a program on its own (`105/11`): the file must sit under a directory the
//! person listed at this machine ([`crate::Config::binary_dirs`]); none listed refuses the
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
        .config
        .binary_dirs
        .iter()
        .filter_map(|dir| std::fs::canonicalize(dir).ok())
        .any(|dir| canonical.starts_with(dir));
    if listed {
        Ok(canonical)
    } else {
        Err(refused("binary_not_listed"))
    }
}

/// `sha256:<hex>` of the file at `path`, read through one handle that is also checked to be a
/// regular file no one else may write.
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
        use std::os::unix::fs::PermissionsExt;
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
