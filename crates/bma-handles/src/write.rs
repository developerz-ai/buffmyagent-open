//! [`Writer`]: a body streamed into a new local handle, 64 KiB at a time.
//!
//! Each chunk is scanned, its bytes reserved against the enrolment's budget, sealed and appended.
//! The plaintext is held only in memory (a zeroized buffer of at most one chunk). A write that
//! fails or goes past the handle limit removes its file and gives its reservation back: there is
//! never a cut file, and dropping an unfinished writer does the same.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;

use bma_exec::handle::new_handle_id;
use bma_exec::{HandleOwner, Stored};
use bma_types::Code;
use bma_vault::OsRandom;
use zeroize::Zeroizing;

use crate::crypt::HandleKey;
use crate::quota::{Body, Entry, FileId};
use crate::scan::Scanner;
use crate::settings::CHUNK;
use crate::store::Store;

/// A handle being written. Finish it with [`Writer::finish`].
pub struct Writer<'a> {
    store: &'a Store,
    owner: HandleOwner,
    id: String,
    content_type: Option<String>,
    key: HandleKey,
    file: Option<File>,
    path: PathBuf,
    file_id: FileId,
    scanner: Scanner,
    pending: Zeroizing<Vec<u8>>,
    chunks: u64,
    written: u64,
    reserved: u64,
    evicted: bool,
}

impl std::fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("id", &self.id)
            .field("written", &self.written)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Starts a new local handle for `owner`. `content_type` is the upstream's, when known.
    ///
    /// # Errors
    ///
    /// `X_HELPER_OFFLINE` once the store is closed; `X_HELPER_BUSY` when the file cannot be made.
    pub fn writer(
        &self,
        owner: &HandleOwner,
        content_type: Option<&str>,
    ) -> Result<Writer<'_>, Code> {
        if self.closed() {
            return Err(Code::HelperOffline);
        }
        let id = new_handle_id(&mut OsRandom)?;
        let key = self.handle_key(&id).map_err(|_| Code::HelperOffline)?;
        let path = self.dir.join(&id);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).map_err(|_| Code::HelperBusy)?;
        let file_id = file_id(&file).map_err(|_| Code::HelperBusy)?;
        Ok(Writer {
            store: self,
            owner: owner.clone(),
            id,
            content_type: content_type.map(str::to_owned),
            key,
            file: Some(file),
            path,
            file_id,
            scanner: Scanner::default(),
            pending: Zeroizing::new(Vec::with_capacity(CHUNK)),
            chunks: 0,
            written: 0,
            reserved: 0,
            evicted: false,
        })
    }
}

impl Writer<'_> {
    /// Appends `data`.
    ///
    /// # Errors
    ///
    /// `X_HOST_RESPONSE_TOO_LARGE` past the handle limit, `X_HELPER_BUSY` when the budget is held
    /// by other writes or the disk refuses. The handle is gone after any error.
    pub fn write(&mut self, mut data: &[u8]) -> Result<(), Code> {
        if self.file.is_none() {
            return Err(Code::HelperBusy);
        }
        let total = self.written + self.pending.len() as u64 + data.len() as u64;
        if total > self.store.settings.handle_bytes() {
            self.abort();
            return Err(Code::HostResponseTooLarge);
        }
        while !data.is_empty() {
            if self.pending.is_empty() && data.len() >= CHUNK {
                let (chunk, rest) = data.split_at(CHUNK);
                self.seal(chunk)?;
                data = rest;
                continue;
            }
            let take = (CHUNK - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == CHUNK {
                let full = std::mem::replace(&mut self.pending, Zeroizing::new(Vec::new()));
                self.seal(&full)?;
                self.pending = full;
                self.pending.clear();
            }
        }
        Ok(())
    }

    fn seal(&mut self, plain: &[u8]) -> Result<(), Code> {
        let sealed = self.reserve_and_seal(plain);
        let Some(file) = self.file.as_mut() else {
            return Err(Code::HelperBusy);
        };
        match sealed.and_then(|sealed| file.write_all(&sealed).map_err(|_| Code::HelperBusy)) {
            Ok(()) => {
                self.chunks += 1;
                self.written += plain.len() as u64;
                Ok(())
            }
            Err(code) => {
                self.abort();
                Err(code)
            }
        }
    }

    fn reserve_and_seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, Code> {
        let size = plain.len() as u64;
        let mut index = self.store.index()?;
        let evicted = index.reserve(size, self.store.settings.enrolment_bytes())?;
        drop(index);
        self.reserved += size;
        self.evicted |= !evicted.is_empty();
        self.store.delete(evicted);
        self.scanner.feed(plain);
        self.key.seal(self.chunks, plain)
    }

    /// Seals the rest and makes the handle readable, living from `now`.
    ///
    /// # Errors
    ///
    /// As [`Writer::write`], and `X_HELPER_OFFLINE` when the store closed meanwhile.
    pub fn finish(mut self, content_type: Option<&str>, now: u64) -> Result<Stored, Code> {
        if !self.pending.is_empty() {
            let rest = std::mem::replace(&mut self.pending, Zeroizing::new(Vec::new()));
            self.seal(&rest)?;
        }
        if self.file.take().is_none() {
            return Err(Code::HelperBusy);
        }
        if self.store.closed() {
            self.abort();
            return Err(Code::HelperOffline);
        }
        let scanner = std::mem::take(&mut self.scanner);
        let meta = scanner.finish();
        let content_type = content_type
            .map(str::to_owned)
            .or_else(|| self.content_type.take())
            .unwrap_or_else(|| sniff(&meta));
        let entry = Entry {
            id: self.id.clone(),
            owner: self.owner.clone(),
            body: Body::Local {
                path: self.path.clone(),
                file_id: self.file_id,
            },
            content_type,
            created: now,
            expires: now.saturating_add(self.store.settings.ttl_seconds()),
            meta: std::sync::Arc::new(meta),
        };
        let mut index = self.store.index()?;
        let expired = index.expire(now);
        index.commit(entry, self.reserved);
        drop(index);
        self.store.delete(expired);
        self.reserved = 0;
        self.path = PathBuf::new();
        tracing::debug!(handle = %self.id, bytes = self.written, "handles: stored");
        Ok(Stored {
            id: std::mem::take(&mut self.id),
            evicted: self.evicted,
        })
    }

    /// Removes the file and gives the reservation back. Idempotent.
    fn abort(&mut self) {
        self.file = None;
        if !self.path.as_os_str().is_empty() {
            if let Err(error) = fs::remove_file(&self.path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(kind = ?error.kind(), "handles: a cut file could not be removed");
            }
            self.path = PathBuf::new();
        }
        if self.reserved > 0
            && let Ok(mut index) = self.store.index()
        {
            index.release(self.reserved);
            self.reserved = 0;
        }
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        self.abort();
    }
}

/// The content type of a body stored without one.
pub(crate) fn sniff(meta: &crate::scan::Meta) -> String {
    if meta.shape.is_some() {
        "application/json".into()
    } else if meta.utf8 {
        "text/plain; charset=utf-8".into()
    } else {
        "application/octet-stream".into()
    }
}

#[cfg(unix)]
fn file_id(file: &File) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(not(unix))]
fn file_id(_file: &File) -> std::io::Result<FileId> {
    Ok(FileId::default())
}
