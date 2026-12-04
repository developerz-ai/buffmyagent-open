//! A record file written whole: a temp file in the same directory, synced, then renamed in. A
//! crash leaves the old record or the new one, never a truncated one. A run's own thread only
//! ever replaces a record that is there ([`replace`]): once a stop or a recovery removed it,
//! nothing writes it again.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A fresh temp file next to `file`, holding `text`, synced. Its name starts with a dot.
fn temp_with(file: &Path, text: &[u8]) -> std::io::Result<PathBuf> {
    let dir = file.parent().unwrap_or(Path::new("."));
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".record-{}-{n}.tmp", std::process::id()));
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let written = out.write_all(text).and_then(|()| out.sync_all());
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(temp)
}

fn sync_dir(file: &Path) {
    if let Some(dir) = file.parent()
        && let Err(error) = std::fs::File::open(dir).and_then(|dir| dir.sync_all())
    {
        tracing::warn!(kind = ?error.kind(), "the runs directory could not be synced");
    }
}

/// Writes `text` as `file`, created or replaced.
pub(crate) fn create(file: &Path, text: &[u8]) -> std::io::Result<()> {
    let temp = temp_with(file, text)?;
    if let Err(error) = std::fs::rename(&temp, file) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    sync_dir(file);
    Ok(())
}

/// Replaces `file` with `text` only if `file` is there: `false`, and nothing written, when it
/// is not. On Linux the swap is one `renameat2(RENAME_EXCHANGE)`, which fails when the record
/// is gone; elsewhere a check then a rename (a removal in between can be undone: stated).
pub(crate) fn replace(file: &Path, text: &[u8]) -> std::io::Result<bool> {
    let temp = temp_with(file, text)?;
    #[cfg(target_os = "linux")]
    let swapped = {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        match renameat_with(CWD, &temp, CWD, file, RenameFlags::EXCHANGE) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(std::io::Error::from(error)),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let swapped = if file.exists() {
        std::fs::rename(&temp, file).map(|()| true)
    } else {
        Ok(false)
    };
    // After an exchange the temp name holds the old record; otherwise the unused new one.
    let _ = std::fs::remove_file(&temp);
    if swapped.as_ref().is_ok_and(|done| *done) {
        sync_dir(file);
    }
    swapped
}
