//! The key service as the vault calls it: names as text, refusals as codes, and a conflict as an
//! answer instead of an error, because every writer here has something to do when it loses.

use std::sync::Arc;

use bma_keysvc::{
    Fetched, Generation, KeyError, KeyService, Listed, Object, ObjectName, Precondition,
    RootVersion, Wrapped,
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

    pub(crate) fn delete(&self, object: &str) -> Result<(), Code> {
        self.0.delete(&name(object)?).map_err(code)
    }

    pub(crate) fn list(&self, prefix: &str) -> Result<Vec<Listed>, Code> {
        self.0.list(prefix).map_err(code)
    }

    /// Deletes every object under `prefix` that `keep` does not name. Answers how many.
    pub(crate) fn delete_under(
        &self,
        prefix: &str,
        keep: impl Fn(&str) -> bool,
    ) -> Result<u64, Code> {
        let mut deleted = 0;
        for listed in self.list(prefix)? {
            if !keep(listed.name.as_str()) {
                self.0.delete(&listed.name).map_err(code)?;
                deleted += 1;
            }
        }
        Ok(deleted)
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
