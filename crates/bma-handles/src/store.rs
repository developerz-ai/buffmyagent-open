//! [`Store`]: one enrolment's handles under `<Dirs.state>/handles/`.
//!
//! Opening the store wipes the directory (a handle never outlives the process that made its key),
//! makes it 0700 and draws a new master key. Bodies are written as sealed 64 KiB chunks to files
//! of mode 0600 named by the handle id; the id is ours, never a caller's string. A handle is
//! looked up in memory by id and owner before any file is touched.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use bma_exec::HandleOwner;
use bma_types::Code;
use bma_vault::OsRandom;

use crate::crypt::{HandleKey, MasterKey};
use crate::provider::{FileProvider, ObjectRef};
use crate::quota::{Entry, Index};
use crate::settings::{Clock, Settings};

/// The directory under the enrolment's state directory.
pub const HANDLES_DIR: &str = "handles";

/// One enrolment's result handles. Shared by the executor (as its `HandleSink`) and the
/// `handle.*` capability: see [`crate::open_for`].
pub struct Store {
    pub(crate) dir: PathBuf,
    pub(crate) settings: Settings,
    clock: Arc<dyn Clock>,
    key: RwLock<Option<MasterKey>>,
    pub(crate) index: Mutex<Index>,
    providers: Mutex<HashMap<String, Arc<dyn FileProvider>>>,
    created: Mutex<Vec<ObjectRef>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.dir)
            .field("bytes", &self.bytes())
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Opens the store of the enrolment whose state directory is `state`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` when `<state>/handles` is a link or not a directory, or cannot
    /// be made or emptied; `X_SECRET_SOURCE_UNAVAILABLE` when no key can be drawn.
    pub fn open(
        state: &Path,
        settings: Settings,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, Code> {
        let dir = state.join(HANDLES_DIR);
        prepare_dir(&dir).map_err(|_| Code::HelperEnrolmentInvalid)?;
        let key = MasterKey::generate(&mut OsRandom)?;
        Ok(Arc::new(Self {
            dir,
            settings,
            clock,
            key: RwLock::new(Some(key)),
            index: Mutex::new(Index::default()),
            providers: Mutex::new(HashMap::new()),
            created: Mutex::new(Vec::new()),
        }))
    }

    /// The bounds this store enforces.
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.settings
    }

    /// The directory the handle files are in.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Now, by the store's clock.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    /// Bytes held by local handles.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.index().map_or(0, |index| index.held())
    }

    /// Sets or clears the default file provider of `project`.
    pub fn set_file_provider(&self, project: &str, provider: Option<Arc<dyn FileProvider>>) {
        if let Ok(mut providers) = self.providers.lock() {
            match provider {
                Some(provider) => providers.insert(project.to_owned(), provider),
                None => providers.remove(project),
            };
        }
    }

    /// Every object this store created at a file provider, dropped or not.
    #[must_use]
    pub fn created_objects(&self) -> Vec<ObjectRef> {
        self.created.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub(crate) fn provider(&self, project: &str) -> Option<Arc<dyn FileProvider>> {
        self.providers.lock().ok()?.get(project).cloned()
    }

    pub(crate) fn record_object(&self, object: &ObjectRef) {
        if let Ok(mut created) = self.created.lock() {
            created.push(object.clone());
        }
    }

    pub(crate) fn index(&self) -> Result<MutexGuard<'_, Index>, Code> {
        self.index.lock().map_err(|_| Code::HelperBusy)
    }

    /// The key of handle `id`, while the store is open.
    pub(crate) fn handle_key(&self, id: &str) -> Result<HandleKey, Code> {
        let key = self.key.read().map_err(|_| Code::BrokerHandleNotFound)?;
        key.as_ref()
            .ok_or(Code::BrokerHandleNotFound)?
            .handle_key(id)
    }

    /// True once [`Store::close`] ran.
    pub(crate) fn closed(&self) -> bool {
        self.key.read().map_or(true, |key| key.is_none())
    }

    /// A copy of the live entry `id` of `owner`. Expired entries are swept first.
    pub(crate) fn lookup(&self, owner: &HandleOwner, id: &str, now: u64) -> Result<Entry, Code> {
        let mut index = self.index.lock().map_err(|_| Code::BrokerHandleNotFound)?;
        let expired = index.expire(now);
        let found = index.find(owner, id, now).cloned();
        drop(index);
        self.delete(expired);
        found.ok_or(Code::BrokerHandleNotFound)
    }

    /// Drops every handle expired now, with its file, and says how many went. The capability's
    /// probe calls it, so the daemon's status tick sweeps even when nothing is read or written.
    pub fn sweep(&self) -> usize {
        let now = self.now();
        let expired = self
            .index()
            .map(|mut index| index.expire(now))
            .unwrap_or_default();
        let count = expired.len();
        self.delete(expired);
        count
    }

    /// Drops `id` whatever its owner: its file failed a check and nothing of it is answered again.
    pub(crate) fn forget(&self, id: &str) {
        let removed = self.index().ok().and_then(|mut index| index.remove(id));
        self.delete(removed);
    }

    /// Drops handle `id` of `owner`. True when it was there and `owner`'s.
    pub fn drop_one(&self, owner: &HandleOwner, id: &str) -> bool {
        let Ok(mut index) = self.index() else {
            return false;
        };
        let now = self.now();
        let mine = index.find(owner, id, now).is_some();
        let removed = if mine { index.remove(id) } else { None };
        drop(index);
        let dropped = removed.is_some();
        self.delete(removed);
        dropped
    }

    /// Drops every handle `select` picks and says how many went.
    pub fn drop_where(&self, select: impl Fn(&HandleOwner) -> bool) -> usize {
        let removed = self
            .index()
            .map(|mut index| index.take_where(|entry| select(&entry.owner)))
            .unwrap_or_default();
        let count = removed.len();
        self.delete(removed);
        count
    }

    /// Zeroizes the key and removes every file: the daemon is exiting. Later calls find nothing.
    pub fn close(&self) {
        if let Ok(mut key) = self.key.write() {
            *key = None;
        }
        self.drop_where(|_| true);
        if let Err(error) = wipe(&self.dir) {
            tracing::warn!(kind = ?error.kind(), "handles: a file could not be removed at exit");
        }
    }

    /// Deletes the local files of `entries`.
    pub(crate) fn delete(&self, entries: impl IntoIterator<Item = Entry>) {
        for entry in entries {
            if let crate::quota::Body::Local { path, .. } = &entry.body
                && let Err(error) = fs::remove_file(path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(kind = ?error.kind(), "handles: a dropped file could not be removed");
            }
        }
    }
}

/// Makes `dir` (0700), refusing a link, and empties it.
fn prepare_dir(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        Ok(_) => wipe(dir)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir)?;
        }
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Removes everything inside `dir`, following no link.
fn wipe(dir: &Path) -> std::io::Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            fs::remove_dir_all(item.path())?;
        } else {
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}
