//! [`FakeKeyService`]: the key service on a local directory, for development, tests and the
//! red-team suite. Not for production: its root key sits on the same disk as everything else.
//!
//! Any number of instances, in one process or in several, may open one directory: every write
//! happens under the directory's lock file, so create-only and compare-and-swap have exactly one
//! winner, and generations come from one counter on disk. The test hooks
//! ([`FakeKeyService::count`], [`FakeKeyService::fail_next`], [`FakeKeyService::fail_after`],
//! [`FakeKeyService::hold_next`]) belong to the instance.

mod disk;
mod hooks;
mod root;

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub use hooks::Op;

use crate::KeyService;
use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{
    Clock, DeleteIf, Fetched, Generation, ListPage, Object, Precondition, RootVersion, Wrapped,
};
use hooks::Hooks;

/// The file-backed key service. See the module comment.
pub struct FakeKeyService {
    dir: PathBuf,
    clock: Clock,
    hooks: Hooks,
}

impl FakeKeyService {
    /// Opens `dir`, creating its layout and root key version 1 if they are not there. `clock`
    /// dates every write.
    pub fn open(dir: &Path, clock: Clock) -> Result<Self, KeyError> {
        std::fs::create_dir_all(dir).map_err(disk::io)?;
        let _held = disk::lock(dir, true)?;
        disk::init(dir)?;
        if root::current(dir)?.is_none() {
            root::add(dir)?;
        }
        Ok(Self {
            dir: dir.to_owned(),
            clock,
            hooks: Hooks::default(),
        })
    }

    /// Adds a root key version and wraps under it from now on. Older versions still unwrap.
    pub fn rotate_root(&self) -> Result<RootVersion, KeyError> {
        let _held = disk::lock(&self.dir, true)?;
        root::add(&self.dir)
    }

    /// TEST HOOK: calls of `op` whose key starts with `prefix`, failed ones included. The key is
    /// the object name for object methods, the prefix for `list`, the additional data as text for
    /// `wrap` and `unwrap` (so `{"org":"<id>"` counts one org's unwraps), and empty otherwise.
    #[must_use]
    pub fn count(&self, op: Op, prefix: &str) -> u64 {
        self.hooks.count(op, prefix)
    }

    /// TEST HOOK: the next call of `op` answers `error` and does nothing. Several queue up.
    pub fn fail_next(&self, op: Op, error: KeyError) {
        self.hooks.fail_next(op, error);
    }

    /// TEST HOOK: `calls` more calls of any method run, then every call answers
    /// [`KeyError::Unavailable`] until [`FakeKeyService::heal`]: a crash between two writes.
    pub fn fail_after(&self, calls: u64) {
        self.hooks.fail_after(calls);
    }

    /// TEST HOOK: the next call of `op` is counted and then waits until the returned sender is
    /// sent on or dropped: a key service that is slow to answer, for as long as a test says.
    #[must_use]
    pub fn hold_next(&self, op: Op) -> std::sync::mpsc::Sender<()> {
        self.hooks.hold_next(op)
    }

    /// TEST HOOK: drops every injected failure.
    pub fn heal(&self) {
        self.hooks.heal();
    }

    /// TEST HOOK: sets every counter back to zero.
    pub fn reset_counts(&self) {
        self.hooks.reset_counts();
    }

    fn read(&self, name: &ObjectName) -> Result<Option<Object>, KeyError> {
        let _held = disk::lock(&self.dir, false)?;
        disk::read_object(&disk::object_path(&self.dir, name))
    }
}

fn text(aad: &[u8]) -> String {
    String::from_utf8_lossy(aad).into_owned()
}

impl KeyService for FakeKeyService {
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Wrapped, KeyError> {
        self.hooks.enter(Op::Wrap, &text(aad))?;
        let _held = disk::lock(&self.dir, false)?;
        let version = root::current(&self.dir)?.ok_or(KeyError::Invalid)?;
        root::wrap(&self.dir, version, plaintext, aad)
    }

    fn unwrap(&self, wrapped: &Wrapped, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.hooks.enter(Op::Unwrap, &text(aad))?;
        root::unwrap(&self.dir, wrapped, aad)
    }

    fn current_root(&self) -> Result<RootVersion, KeyError> {
        self.hooks.enter(Op::CurrentRoot, "")?;
        let _held = disk::lock(&self.dir, false)?;
        root::current(&self.dir)?.ok_or(KeyError::Invalid)
    }

    fn get(&self, name: &ObjectName) -> Result<Option<Object>, KeyError> {
        self.hooks.enter(Op::Get, name.as_str())?;
        self.read(name)
    }

    fn get_if_changed(&self, name: &ObjectName, known: Generation) -> Result<Fetched, KeyError> {
        self.hooks.enter(Op::GetIfChanged, name.as_str())?;
        Ok(match self.read(name)? {
            None => Fetched::Missing,
            Some(object) if object.generation == known => Fetched::Unchanged,
            Some(object) => Fetched::Changed(object),
        })
    }

    fn put(
        &self,
        name: &ObjectName,
        bytes: &[u8],
        pre: Precondition,
    ) -> Result<Generation, KeyError> {
        self.hooks.enter(Op::Put, name.as_str())?;
        let _held = disk::lock(&self.dir, true)?;
        let path = disk::object_path(&self.dir, name);
        let found = disk::read_object(&path)?.map(|object| object.generation);
        let holds = match pre {
            Precondition::CreateOnly => found.is_none(),
            Precondition::Matches(generation) => found == Some(generation),
            Precondition::Any => true,
        };
        if !holds {
            return Err(KeyError::Conflict);
        }
        let generation = disk::next_generation(&self.dir)?;
        let content = disk::encode_object(generation, (self.clock)(), bytes);
        disk::write_atomic(&self.dir, &path, &content)?;
        Ok(generation)
    }

    fn delete(&self, name: &ObjectName, pre: DeleteIf) -> Result<(), KeyError> {
        self.hooks.enter(Op::Delete, name.as_str())?;
        let _held = disk::lock(&self.dir, true)?;
        let path = disk::object_path(&self.dir, name);
        // Compared under the exclusive lock: no write lands between the check and the remove.
        if let DeleteIf::Matches(generation) = pre {
            match disk::read_object(&path)? {
                Some(object) if object.generation != generation => {
                    return Err(KeyError::Conflict);
                }
                _ => {}
            }
        }
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(disk::io(error)),
        }
    }

    fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<ListPage, KeyError> {
        self.hooks.enter(Op::List, prefix)?;
        if !(1..=crate::MAX_PAGE).contains(&max) {
            return Err(KeyError::Invalid);
        }
        let _held = disk::lock(&self.dir, false)?;
        let (all, foreign) = disk::walk(&self.dir)?;
        let after = |name: &str| token.is_none_or(|token| name > token);
        let mut rest = all.into_iter().filter(|listed| {
            listed.name.as_str().starts_with(prefix) && after(listed.name.as_str())
        });
        let items: Vec<_> = rest.by_ref().take(max).collect();
        let next = match (rest.next(), items.last()) {
            (Some(_), Some(last)) => Some(last.name.as_str().to_owned()),
            _ => None,
        };
        // Counted once: on the page whose range of names holds them.
        let skipped = foreign
            .iter()
            .filter(|name| name.starts_with(prefix) && after(name))
            .filter(|name| next.as_deref().is_none_or(|last| name.as_str() <= last))
            .count();
        Ok(ListPage {
            items,
            skipped: skipped as u64,
            next,
        })
    }

    fn ready(&self) -> Result<(), KeyError> {
        self.hooks.enter(Op::Ready, "")?;
        let _held = disk::lock(&self.dir, false)?;
        root::current(&self.dir)?.ok_or(KeyError::Invalid).map(drop)
    }
}
