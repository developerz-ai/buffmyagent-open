//! `pins.json` and `gates.json` on disk: the body plus an HMAC-SHA256 under a key the daemon keeps
//! in the OS keystore (slice 06), written mode 0600 by atomic rename.
//!
//! File layout: one header line `bma-sealed v1 <64 hex MAC>` then the JSON body. Any flipped byte
//! fails the MAC (or the header), and the caller treats the file as tampered: every gated call
//! refuses until `buffmyagent pair` or `buffmyagent approvers repair` runs. The JSON stays readable
//! by a person.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::encoding::{hex, sha256_hex};

const HEADER: &str = "bma-sealed v1 ";

/// The MAC key. Its bytes never print; a clone is zeroed on drop like the original.
#[derive(Clone)]
pub struct MacKey(Zeroizing<[u8; 32]>);

impl MacKey {
    /// A key from its 32 bytes, as the keystore returns them.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn mac(&self, body: &[u8]) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0.as_ref()).ok()?;
        mac.update(body);
        Some(mac)
    }
}

impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacKey(..)")
    }
}

/// What reading a sealed file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened<T> {
    /// No file yet.
    Missing,
    /// The MAC, the header or the JSON is wrong: someone or something changed the file.
    Tampered,
    /// The body, verified.
    Ok(T),
}

/// Errors writing a sealed file.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The value has no JSON form.
    #[error("the value could not be written as JSON")]
    Json,
    /// The disk refused.
    #[error("the file could not be written: {0}")]
    Io(#[from] io::Error),
    /// The file was written but its anchor could not be recorded: it now reads as tampered.
    #[error("the file's anchor could not be recorded")]
    Anchor,
    /// The file changed since the caller read it, or the new `rev` does not increase.
    #[error("the file changed since it was read")]
    Stale,
    /// The new `rev` is past the last one a set may have.
    #[error("the set cannot change again: its rev is at its end")]
    Spent,
    /// The new pins would bring back a key this helper revoked.
    #[error("a key in the new pins was revoked on this helper")]
    Revoked,
}

/// The file bytes for `body`.
#[must_use]
pub fn seal(key: &MacKey, body: &[u8]) -> Vec<u8> {
    let tag = key
        .mac(body)
        .map(|mac| hex(&mac.finalize().into_bytes()))
        .unwrap_or_default();
    let mut out = format!("{HEADER}{tag}\n").into_bytes();
    out.extend_from_slice(body);
    out
}

/// The verified body of a sealed file, or `None` when anything in it was changed.
#[must_use]
pub fn open<'a>(key: &MacKey, file: &'a [u8]) -> Option<&'a [u8]> {
    let (header, body) = split(file)?;
    let tag = header.strip_prefix(HEADER.as_bytes())?;
    let tag = unhex(tag)?;
    key.mac(body)?.verify_slice(&tag).ok()?;
    Some(body)
}

/// The body without checking the MAC: only for `approvers repair`, after a person at the machine
/// has read what it holds.
#[must_use]
pub fn body_unverified(file: &[u8]) -> Option<&[u8]> {
    split(file).map(|(_, body)| body)
}

/// Verifies sealed file bytes and reads the body as JSON.
#[must_use]
pub fn parse<T: DeserializeOwned>(key: &MacKey, file: &[u8]) -> Opened<T> {
    open(key, file)
        .and_then(|body| serde_json::from_slice(body).ok())
        .map_or(Opened::Tampered, Opened::Ok)
}

/// Reads `path`: `None` when there is no file.
///
/// # Errors
///
/// The disk refused for another reason than a missing file.
pub fn read_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads and verifies `path` as JSON.
///
/// # Errors
///
/// The disk refused for another reason than a missing file.
pub fn read<T: DeserializeOwned>(key: &MacKey, path: &Path) -> io::Result<Opened<T>> {
    Ok(read_bytes(path)?.map_or(Opened::Missing, |file| parse(key, &file)))
}

/// Writes `value` sealed, mode 0600, by writing a sibling file and renaming it over `path`. On Unix
/// both are on the disk when it returns, as far as the file system can say so ([`Folder`]). Returns
/// the SHA-256 hex of the bytes written, which the caller anchors.
///
/// # Errors
///
/// The value has no JSON form, or the disk refused.
pub fn write<T: Serialize>(key: &MacKey, path: &Path, value: &T) -> Result<String, WriteError> {
    let mut body = serde_json::to_vec_pretty(value).map_err(|_| WriteError::Json)?;
    body.push(b'\n');
    let file = seal(key, &body);
    write_bytes(path, &file)?;
    Ok(sha256_hex(&file))
}

// In the browser build `File` has no `Drop` (and no file is ever written): the drop is for the
// native build, where it closes the file before the rename.
#[cfg_attr(target_arch = "wasm32", allow(clippy::drop_non_drop))]
pub(crate) fn write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    let folder = Folder::of(path)?;
    // A stale sibling (or a link planted there) is removed, and the new file is created fresh:
    // it never inherits another file's mode and never follows a link.
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    folder.sync()
}

/// The folder a file is about to be renamed in. Opened before the rename, so that one that cannot be
/// opened is refused with the old file still in place: a file that is there and has no anchor yet is
/// one nobody reads.
#[derive(Debug)]
pub struct Folder(#[cfg(unix)] fs::File);

impl Folder {
    /// The folder of `path`.
    ///
    /// # Errors
    ///
    /// The disk refused to open it.
    #[cfg(unix)]
    pub fn of(path: &Path) -> io::Result<Self> {
        let folder = path.parent().filter(|at| !at.as_os_str().is_empty());
        fs::File::open(folder.unwrap_or(Path::new("."))).map(Self)
    }

    /// Waits until the folder is on the disk, and with it that a file was renamed in it. Without it
    /// a power loss can bring back the file before it, when the ledger already holds the anchor of
    /// the new one, or a rule the person took back.
    ///
    /// # Errors
    ///
    /// The disk refused: whether the new file stays is not known.
    #[cfg(unix)]
    pub fn sync(&self) -> io::Result<()> {
        match self.0.sync_all() {
            // This file system has no such call: nothing more can be asked of it.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            synced => synced,
        }
    }

    /// Elsewhere a folder cannot be opened as a file: the rename is all there is.
    ///
    /// # Errors
    ///
    /// None.
    #[cfg(not(unix))]
    pub fn of(_path: &Path) -> io::Result<Self> {
        Ok(Self())
    }

    /// Nothing to wait for.
    ///
    /// # Errors
    ///
    /// None.
    #[cfg(not(unix))]
    pub fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

fn split(file: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = file.iter().position(|byte| *byte == b'\n')?;
    Some((&file[..end], &file[end + 1..]))
}

fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() != 64 {
        return None;
    }
    text.chunks(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            };
            Some(digit(pair[0])? << 4 | digit(pair[1])?)
        })
        .collect()
}
