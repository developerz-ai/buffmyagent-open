//! [`Source`]: the plaintext of one handle, a chunk at a time, and [`Cursor`] over it.
//!
//! The owner check is done in memory before the file is opened. The file is opened without
//! following a link and must be the file that was written (same device and inode, same length);
//! every chunk must authenticate under the handle's key at its own position. Any failure drops
//! the handle and answers `X_BROKER_HANDLE_NOT_FOUND`, never bytes that were not ours.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use bma_exec::HandleOwner;
use bma_types::Code;
use zeroize::Zeroizing;

use crate::crypt::{HandleKey, TAG};
use crate::provider::{FileProvider, ObjectRef};
use crate::quota::{Body, Entry, FileId};
use crate::settings::{CHUNK, READ_MAX};
use crate::store::Store;

const NOT_FOUND: Code = Code::BrokerHandleNotFound;

/// Why a chunk could not be read.
enum Failed {
    /// The body is gone or changed: the handle is forgotten.
    Body,
    /// The file provider refused or did not answer: its code is the answer, the handle stays.
    Provider(Code),
}

enum Backing {
    Local {
        file: File,
        key: Box<HandleKey>,
    },
    Object {
        provider: Arc<dyn FileProvider>,
        object: ObjectRef,
    },
}

/// One handle, open for reading.
pub(crate) struct Source<'a> {
    store: &'a Store,
    pub(crate) entry: Entry,
    backing: Backing,
    cached: Option<(u64, Zeroizing<Vec<u8>>)>,
}

impl<'a> Source<'a> {
    /// Opens handle `id` of `owner`.
    pub(crate) fn open(
        store: &'a Store,
        owner: &HandleOwner,
        id: &str,
        now: u64,
    ) -> Result<Self, Code> {
        let entry = store.lookup(owner, id, now)?;
        let backing = match &entry.body {
            Body::Local { path, file_id } => {
                let opened = open_local(path, *file_id, sealed_len(entry.meta.bytes))
                    .and_then(|file| Ok((file, store.handle_key(&entry.id)?)));
                match opened {
                    Ok((file, key)) => Backing::Local {
                        file,
                        key: Box::new(key),
                    },
                    Err(_) => {
                        store.forget(&entry.id);
                        return Err(NOT_FOUND);
                    }
                }
            }
            Body::File(object) => Backing::Object {
                provider: store.provider(&owner.project).ok_or(NOT_FOUND)?,
                object: object.clone(),
            },
        };
        Ok(Self {
            store,
            entry,
            backing,
            cached: None,
        })
    }

    /// The body's size.
    pub(crate) fn size(&self) -> u64 {
        self.entry.meta.bytes
    }

    /// The plaintext of chunk `index` (empty past the end).
    pub(crate) fn chunk(&mut self, index: u64) -> Result<&[u8], Code> {
        if self.cached.as_ref().is_none_or(|(at, _)| *at != index) {
            self.cached = None;
            match self.load(index) {
                Ok(plain) => self.cached = Some((index, plain)),
                // The provider did not answer: the handle stays, the caller may retry.
                Err(Failed::Provider(code)) => return Err(code),
                Err(Failed::Body) => {
                    self.store.forget(&self.entry.id);
                    return Err(NOT_FOUND);
                }
            }
        }
        Ok(self
            .cached
            .as_ref()
            .map_or(&[][..], |(_, plain)| plain.as_slice()))
    }

    fn load(&self, index: u64) -> Result<Zeroizing<Vec<u8>>, Failed> {
        let start = index.saturating_mul(CHUNK as u64);
        let size = self.size();
        if start >= size {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let plain_len = (size - start).min(CHUNK as u64);
        match &self.backing {
            Backing::Local { file, key } => {
                let at = index.saturating_mul((CHUNK + TAG) as u64);
                let mut sealed =
                    vec![0u8; usize::try_from(plain_len).map_err(|_| Failed::Body)? + TAG];
                read_at(file, &mut sealed, at).map_err(|_| Failed::Body)?;
                key.open(index, &sealed).map_err(|_| Failed::Body)
            }
            Backing::Object { provider, object } => {
                let bytes = provider
                    .get(object, start, plain_len)
                    .map_err(Failed::Provider)?;
                // A short object is not the one stored.
                if bytes.len() as u64 != plain_len {
                    return Err(Failed::Body);
                }
                Ok(Zeroizing::new(bytes))
            }
        }
    }

    /// `len` bytes (at most 128 KiB) from `offset`. Past the end: fewer, or none.
    pub(crate) fn read(&mut self, offset: u64, len: u64) -> Result<Vec<u8>, Code> {
        let end = offset
            .saturating_add(len.min(READ_MAX as u64))
            .min(self.size());
        let mut out = Vec::with_capacity(usize::try_from(end.saturating_sub(offset)).unwrap_or(0));
        let mut cursor = Cursor::new(self, offset);
        while cursor.pos < end {
            let want = usize::try_from(end - cursor.pos).unwrap_or(usize::MAX);
            let slice = cursor.slice()?;
            if slice.is_empty() {
                break;
            }
            let take = want.min(slice.len());
            out.extend_from_slice(&slice[..take]);
            cursor.pos += take as u64;
        }
        Ok(out)
    }
}

/// A position in a [`Source`].
pub(crate) struct Cursor<'s, 'a> {
    pub(crate) src: &'s mut Source<'a>,
    pub(crate) pos: u64,
}

impl<'s, 'a> Cursor<'s, 'a> {
    pub(crate) fn new(src: &'s mut Source<'a>, pos: u64) -> Self {
        Self { src, pos }
    }

    /// The rest of the chunk at the cursor: empty at the end.
    pub(crate) fn slice(&mut self) -> Result<&[u8], Code> {
        let chunk = CHUNK as u64;
        let within = usize::try_from(self.pos % chunk).map_err(|_| NOT_FOUND)?;
        let plain = self.src.chunk(self.pos / chunk)?;
        Ok(plain.get(within..).unwrap_or(&[]))
    }

    /// The byte at the cursor.
    pub(crate) fn peek(&mut self) -> Result<Option<u8>, Code> {
        Ok(self.slice()?.first().copied())
    }
}

/// Bytes on disk of a body of `size` plaintext bytes.
fn sealed_len(size: u64) -> u64 {
    size + size.div_ceil(CHUNK as u64) * TAG as u64
}

#[cfg(unix)]
fn open_local(path: &Path, id: FileId, len: u64) -> Result<File, Code> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty()).map_err(|_| NOT_FOUND)?);
    let meta = file.metadata().map_err(|_| NOT_FOUND)?;
    let same = meta.is_file() && meta.dev() == id.dev && meta.ino() == id.ino && meta.len() == len;
    same.then_some(file).ok_or(NOT_FOUND)
}

#[cfg(windows)]
fn open_local(path: &Path, _id: FileId, len: u64) -> Result<File, Code> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT: open a link itself, never what it points at.
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| NOT_FOUND)?;
    let meta = file.metadata().map_err(|_| NOT_FOUND)?;
    (meta.is_file() && meta.len() == len)
        .then_some(file)
        .ok_or(NOT_FOUND)
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, at)
}

#[cfg(windows)]
fn read_at(file: &File, mut buf: &mut [u8], mut at: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let read = file.seek_read(buf, at)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[read..];
        at += read as u64;
    }
    Ok(())
}
