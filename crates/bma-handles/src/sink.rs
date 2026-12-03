//! The store as the executor's [`HandleSink`]: the daemon hands the same `Arc<Store>` to its
//! executor in place of `MemoryHandles`.
//!
//! A body over 8 MiB of a project that has a file provider goes there; anything else, and any
//! project without one, goes to the local store (the stat says which: `kind`).

use std::sync::Arc;

use bma_exec::handle::new_handle_id;
use bma_exec::{HandleOwner, HandleSink, Stored};
use bma_types::{Code, OrgId};
use bma_vault::OsRandom;
use bytes::Bytes;

use crate::provider::object_key;
use crate::quota::{Body, Entry};
use crate::scan::Scanner;
use crate::settings::{CHUNK, PROVIDER_THRESHOLD};
use crate::source::Source;
use crate::store::Store;
use crate::write::sniff;

impl Store {
    /// Stores `body` for `owner`, with the upstream's content type when known.
    ///
    /// # Errors
    ///
    /// `X_HOST_RESPONSE_TOO_LARGE` over the handle limit (checked before anything is written),
    /// `X_HELPER_BUSY`, `X_HELPER_OFFLINE`, or the file provider's refusal.
    pub fn put_typed(
        &self,
        owner: &HandleOwner,
        body: &[u8],
        content_type: Option<&str>,
        now: u64,
    ) -> Result<Stored, Code> {
        let size = body.len() as u64;
        if size > PROVIDER_THRESHOLD
            && plain_token(&owner.project)
            && let Some(provider) = self.provider(&owner.project)
        {
            return self.put_object(owner, body, content_type, now, provider.as_ref());
        }
        if size > self.settings.handle_bytes() {
            return Err(Code::HostResponseTooLarge);
        }
        let mut writer = self.writer(owner, content_type)?;
        for chunk in body.chunks(CHUNK) {
            writer.write(chunk)?;
        }
        writer.finish(content_type, now)
    }

    fn put_object(
        &self,
        owner: &HandleOwner,
        body: &[u8],
        content_type: Option<&str>,
        now: u64,
        provider: &dyn crate::FileProvider,
    ) -> Result<Stored, Code> {
        if self.closed() {
            return Err(Code::HelperOffline);
        }
        let mut scanner = Scanner::default();
        for chunk in body.chunks(CHUNK) {
            scanner.feed(chunk);
        }
        let meta = scanner.finish();
        let id = new_handle_id(&mut OsRandom)?;
        let object = provider.put(&object_key(owner, &id), body)?;
        self.record_object(&object);
        tracing::debug!(handle = %id, bucket = %object.bucket, key = %object.key, "handles: stored at the file provider");
        let entry = Entry {
            id: id.clone(),
            owner: owner.clone(),
            body: Body::File(object),
            content_type: content_type.map_or_else(|| sniff(&meta), str::to_owned),
            created: now,
            expires: now.saturating_add(self.settings.ttl_seconds()),
            meta: Arc::new(meta),
        };
        let mut index = self.index()?;
        let expired = index.expire(now);
        index.commit(entry, 0);
        drop(index);
        self.delete(expired);
        Ok(Stored { id, evicted: false })
    }
}

/// A project id fit for an object key: letters, digits, `-` and `_`.
fn plain_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl HandleSink for Store {
    fn put(&self, owner: &HandleOwner, body: Bytes, now: u64) -> Result<Stored, Code> {
        self.put_typed(owner, &body, None, now)
    }

    fn read(
        &self,
        owner: &HandleOwner,
        id: &str,
        offset: u64,
        len: u64,
        now: u64,
    ) -> Result<Bytes, Code> {
        let mut source = Source::open(self, owner, id, now)?;
        source.read(offset, len).map(Bytes::from)
    }

    fn drop_handle(&self, owner: &HandleOwner, id: &str) -> bool {
        self.drop_one(owner, id)
    }

    fn drop_org(&self, org: OrgId) {
        self.drop_where(|owner| owner.org == org);
    }
}
