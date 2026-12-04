//! A data key as the key store holds it: `sealed_at (u64 BE) ‖ the wrap under the org key`.
//!
//! The seal time is what a candidate's age is counted from: the 8 minutes `activate` takes it
//! and the 10 after which the sweep deletes it. It is written once, by the seal, and copied
//! through every re-wrap (an org key rotation, `activate`, a seal following a rotation). The
//! store's own date cannot serve: a re-wrap is a new write, so it makes every object young
//! again, and a caller who may ask for rotations could keep a candidate alive for ever.
//!
//! The number is not authenticated on its own. Only a sidecar writes the key store, and a
//! writer there could move the pointer itself.

use bma_types::Code;
use bma_vault::managed::hierarchy::WRAPPED_DATA_KEY_LEN;

/// A stored data key object, read.
pub(crate) struct StoredDataKey<'a> {
    /// When the candidate was sealed, in Unix seconds on the sealing replica's clock.
    pub(crate) sealed_at: u64,
    /// The data key wrapped under the org key.
    pub(crate) wrapped: &'a [u8],
}

/// The object for a wrap sealed at `sealed_at`.
pub(crate) fn encode(sealed_at: u64, wrapped: &[u8]) -> Vec<u8> {
    [&sealed_at.to_be_bytes()[..], wrapped].concat()
}

/// Reads [`encode`] back. `X_SECRET_DECRYPT_FAILED` for bytes of any other length: an object
/// this crate did not write opens nothing.
pub(crate) fn decode(bytes: &[u8]) -> Result<StoredDataKey<'_>, Code> {
    let (sealed_at, wrapped) = bytes
        .split_first_chunk::<8>()
        .filter(|(_, wrapped)| wrapped.len() == WRAPPED_DATA_KEY_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    Ok(StoredDataKey {
        sealed_at: u64::from_be_bytes(*sealed_at),
        wrapped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seal_time_travels_with_the_wrap_and_other_lengths_open_nothing() {
        let wrapped = [7u8; WRAPPED_DATA_KEY_LEN];
        let stored = encode(1_900_000_123, &wrapped);
        let read = decode(&stored).unwrap();
        assert_eq!(
            (read.sealed_at, read.wrapped),
            (1_900_000_123, &wrapped[..])
        );
        for bad in [&stored[1..], &wrapped[..], &[][..]] {
            assert_eq!(decode(bad).err(), Some(Code::SecretDecryptFailed));
        }
    }
}
