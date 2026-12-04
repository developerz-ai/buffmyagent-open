//! The fake's directory. Every write is a temporary file renamed into place, and every mutation
//! runs under one lock file, so instances in one process or in several see one linearizable store.
//!
//! ```text
//! <dir>/lock                      the lock file (flock)
//! <dir>/generation                the last generation given, decimal
//! <dir>/root/<version>            a 32-byte root key, mode 0600
//! <dir>/objects/d_<seg>/o_<last>  one object: generation and created_at (u64 LE), then the bytes
//! <dir>/tmp/                      temporary files before their rename
//! ```
//!
//! Directory segments and object files carry different prefixes, so `a` and `a/b` never collide.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{Generation, Listed, Object};

const HEADER: usize = 16;

/// Any I/O failure is the store being unavailable.
pub(crate) fn io(_: std::io::Error) -> KeyError {
    KeyError::Unavailable
}

/// The lock, held until dropped. A fresh open per call: `flock` excludes other open files, not
/// other threads holding the same one.
pub(crate) struct Held(#[allow(dead_code)] File);

pub(crate) fn lock(dir: &Path, exclusive: bool) -> Result<Held, KeyError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(io)?;
    if exclusive {
        file.lock().map_err(io)?;
    } else {
        file.lock_shared().map_err(io)?;
    }
    Ok(Held(file))
}

/// Creates the layout. Idempotent.
pub(crate) fn init(dir: &Path) -> Result<(), KeyError> {
    for sub in ["root", "objects", "tmp"] {
        fs::create_dir_all(dir.join(sub)).map_err(io)?;
    }
    Ok(())
}

/// Writes `bytes` to `path` atomically, mode 0600. Caller holds the lock.
pub(crate) fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), KeyError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let temp = dir.join("tmp").join(format!(
        "{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temp).map_err(io)?;
    file.write_all(bytes).map_err(io)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io)?;
    }
    fs::rename(&temp, path).map_err(io)
}

/// The next generation, persisted before it is handed out. Caller holds the exclusive lock.
pub(crate) fn next_generation(dir: &Path) -> Result<Generation, KeyError> {
    let path = dir.join("generation");
    let last = match fs::read_to_string(&path) {
        Ok(text) => text.trim().parse::<u64>().map_err(|_| KeyError::Invalid)?,
        Err(error) if error.kind() == ErrorKind::NotFound => 0,
        Err(error) => return Err(io(error)),
    };
    let next = last.checked_add(1).ok_or(KeyError::Invalid)?;
    write_atomic(dir, &path, next.to_string().as_bytes())?;
    Ok(Generation(next))
}

/// Where an object lives.
pub(crate) fn object_path(dir: &Path, name: &ObjectName) -> PathBuf {
    let mut path = dir.join("objects");
    let segments: Vec<&str> = name.segments().collect();
    if let Some((last, parents)) = segments.split_last() {
        for segment in parents {
            path.push(format!("d_{segment}"));
        }
        path.push(format!("o_{last}"));
    }
    path
}

/// Reads one object, `None` when there is none.
pub(crate) fn read_object(path: &Path) -> Result<Option<Object>, KeyError> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(error)),
    };
    let (header, bytes) = raw.split_at_checked(HEADER).ok_or(KeyError::Invalid)?;
    let (generation, created_at) = header.split_at(8);
    let number = |b: &[u8]| {
        b.try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| KeyError::Invalid)
    };
    Ok(Some(Object {
        bytes: bytes.to_vec(),
        generation: Generation(number(generation)?),
        created_at: number(created_at)?,
    }))
}

/// The file content of an object.
pub(crate) fn encode_object(generation: Generation, created_at: u64, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + bytes.len());
    out.extend_from_slice(&generation.0.to_le_bytes());
    out.extend_from_slice(&created_at.to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

/// Every object under `objects/`, by name, and the names of the files there that are not a valid
/// object (as lossy text, for counting by prefix).
pub(crate) fn walk(dir: &Path) -> Result<(Vec<Listed>, Vec<String>), KeyError> {
    let mut found = Vec::new();
    let mut foreign = Vec::new();
    walk_into(&dir.join("objects"), "", &mut found, &mut foreign)?;
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((found, foreign))
}

fn walk_into(
    path: &Path,
    prefix: &str,
    found: &mut Vec<Listed>,
    foreign: &mut Vec<String>,
) -> Result<(), KeyError> {
    for entry in fs::read_dir(path).map_err(io)? {
        let entry = entry.map_err(io)?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if let Some(segment) = file_name.strip_prefix("d_") {
            walk_into(
                &entry.path(),
                &format!("{prefix}{segment}/"),
                found,
                foreign,
            )?;
            continue;
        }
        let text = format!(
            "{prefix}{}",
            file_name.strip_prefix("o_").unwrap_or(&file_name)
        );
        let name = match file_name.strip_prefix("o_").map(|_| ObjectName::new(&text)) {
            Some(Ok(name)) => name,
            _ => {
                foreign.push(text);
                continue;
            }
        };
        // Deleted between the directory read and this one: not listed.
        if let Some(object) = read_object(&entry.path())? {
            found.push(Listed {
                name,
                generation: object.generation,
                created_at: object.created_at,
            });
        }
    }
    Ok(())
}
