//! The key service as the vault calls it: names as text, refusals as codes, and a conflict as an
//! answer instead of an error, because every writer here has something to do when it loses.

use std::sync::Arc;

use bma_keysvc::{
    DeleteIf, Fetched, Generation, KeyError, KeyService, ListPage, Listed, MAX_PAGE, Object,
    ObjectName, Precondition, RootVersion, Wrapped,
};
use bma_types::Code;
use zeroize::Zeroizing;

/// What a conditional write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Put {
    /// Written, at this generation.
    Done(Generation),
    /// The precondition did not hold. Nothing was written.
    Conflict,
}

/// Objects per page of a budgeted delete: what is listed and then not deleted when it stops.
const DELETE_PAGE: usize = 100;

/// The key service behind the vault. Every call blocks.
#[derive(Clone)]
pub(crate) struct Store(pub(crate) Arc<dyn KeyService>);

fn name(text: &str) -> Result<ObjectName, Code> {
    ObjectName::new(text).map_err(|_| Code::SecretValueInvalid)
}

fn code(error: KeyError) -> Code {
    error.code()
}

impl Store {
    pub(crate) fn get(&self, object: &str) -> Result<Option<Object>, Code> {
        self.0.get(&name(object)?).map_err(code)
    }

    pub(crate) fn get_if_changed(&self, object: &str, known: Generation) -> Result<Fetched, Code> {
        self.0.get_if_changed(&name(object)?, known).map_err(code)
    }

    pub(crate) fn put(&self, object: &str, bytes: &[u8], pre: Precondition) -> Result<Put, Code> {
        match self.0.put(&name(object)?, bytes, pre) {
            Ok(generation) => Ok(Put::Done(generation)),
            Err(KeyError::Conflict) => Ok(Put::Conflict),
            Err(error) => Err(code(error)),
        }
    }

    /// Deletes whatever is there: for objects this call wrote itself, or that nothing can name
    /// again.
    pub(crate) fn delete(&self, object: &str) -> Result<(), Code> {
        self.0.delete(&name(object)?, DeleteIf::Any).map_err(code)
    }

    /// Deletes `object` only while it is at `generation`, the one the caller read or listed.
    /// `false`: it was written since, and nothing was deleted.
    pub(crate) fn delete_if(&self, object: &str, generation: Generation) -> Result<bool, Code> {
        match self.0.delete(&name(object)?, DeleteIf::Matches(generation)) {
            Ok(()) => Ok(true),
            Err(KeyError::Conflict) => Ok(false),
            Err(error) => Err(code(error)),
        }
    }

    pub(crate) fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<ListPage, Code> {
        self.0.list_page(prefix, token, max).map_err(code)
    }

    /// Calls `visit` on every object under `prefix`, page by page, so a large prefix is never
    /// held in memory. A name in the store that is not a valid object name is skipped.
    pub(crate) fn each(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&Listed) -> Result<(), Code>,
    ) -> Result<(), Code> {
        let mut token: Option<String> = None;
        loop {
            let page = self.list_page(prefix, token.as_deref(), MAX_PAGE)?;
            page.items.iter().try_for_each(&mut visit)?;
            match page.next {
                Some(next) => token = Some(next),
                None => return Ok(()),
            }
        }
    }

    /// Deletes every object under `prefix` that `keep` does not name, each only at the
    /// generation it was listed with: one written since the listing (an org key rotation
    /// re-wrapped it) is left for the sweep. Answers how many were deleted.
    pub(crate) fn delete_under(
        &self,
        prefix: &str,
        keep: impl Fn(&str) -> bool,
    ) -> Result<u64, Code> {
        let mut deleted = 0;
        self.each(prefix, |listed| {
            if !keep(listed.name.as_str())
                && self.delete_if(listed.name.as_str(), listed.generation)?
            {
                deleted += 1;
            }
            Ok(())
        })?;
        Ok(deleted)
    }

    /// [`Self::delete_under`] of everything, for as long as `go_on` says, asked before each
    /// delete. `false`: something is left, because it stopped early or because an object was
    /// written after it was listed (its delete, pinned to the listed generation, lost). The same
    /// call again deletes what is left.
    pub(crate) fn delete_all_while(
        &self,
        prefix: &str,
        go_on: &dyn Fn() -> bool,
    ) -> Result<bool, Code> {
        let mut token: Option<String> = None;
        let mut all = true;
        loop {
            let page = self.list_page(prefix, token.as_deref(), DELETE_PAGE)?;
            for listed in &page.items {
                if !go_on() {
                    return Ok(false);
                }
                all &= self.delete_if(listed.name.as_str(), listed.generation)?;
            }
            match page.next {
                Some(next) => token = Some(next),
                None => return Ok(all),
            }
        }
    }

    /// Wraps under the current root. The stored form is [`encode_wrapped`]'s.
    pub(crate) fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Code> {
        self.0
            .wrap(plaintext, aad)
            .map(|wrapped| encode_wrapped(&wrapped))
            .map_err(code)
    }

    pub(crate) fn unwrap(&self, stored: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, Code> {
        self.0.unwrap(&decode_wrapped(stored)?, aad).map_err(code)
    }

    pub(crate) fn current_root(&self) -> Result<RootVersion, Code> {
        self.0.current_root().map_err(code)
    }
}

/// A root-wrapped key as stored: `root_version (u32 BE) ‖ the service's ciphertext`.
pub(crate) fn encode_wrapped(wrapped: &Wrapped) -> Vec<u8> {
    [&wrapped.root_version.0.to_be_bytes()[..], &wrapped.bytes].concat()
}

pub(crate) fn decode_wrapped(stored: &[u8]) -> Result<Wrapped, Code> {
    let (version, bytes) = stored
        .split_first_chunk::<4>()
        .ok_or(Code::SecretDecryptFailed)?;
    Ok(Wrapped {
        root_version: RootVersion(u32::from_be_bytes(*version)),
        bytes: bytes.to_vec(),
    })
}

/// The root version a stored wrap names.
pub(crate) fn root_version_of(stored: &[u8]) -> Result<RootVersion, Code> {
    decode_wrapped(stored).map(|wrapped| wrapped.root_version)
}
