//! The device key and what it opens (104/23 point 5).
//!
//! The device key is a non-extractable WebCrypto P-256 key held by the host. The core never sees
//! it: it reads the HPKE `enc` of each wrap a call needs, asks the host for `deriveBits` with it
//! (asynchronous in WebCrypto), and hands the 32-byte results to `bma-vault` through the
//! [`Decapsulator`] seam of slice 06 step 10, the same seam a native helper's key implements.
//! Shared secrets, item keys and the secret value then live in wasm linear memory only, in
//! zeroizing buffers dropped at the end of the call.
//!
//! The same seam opens a managed-vault release (104/25 step 17: the key service re-wraps an item
//! key with HPKE to a listed device key for one call id): its ciphertext carries an `enc` too,
//! read with [`enc_at`] once that format lands, and the HPKE open runs here, in wasm memory.
//!
//! No function of this module, or of the crate, returns a key or a secret to JavaScript.

use bma_types::Code;
use bma_vault::format::{FORMAT_V1, PUBLIC_KEY_LEN, SUITE_V1};
use bma_vault::hpke::{Decapsulator, PublicKeyBytes};
use bma_vault::wrap::WRAP_LEN;
use zeroize::Zeroizing;

use crate::host::Host;

/// The device key for one call: its public key, and the Diffie-Hellman results the host
/// computed for the peers this call opens. Dropped, and zeroed, with the call.
pub(crate) struct DeviceKey {
    public: PublicKeyBytes,
    shared: Vec<(PublicKeyBytes, Zeroizing<[u8; 32]>)>,
}

impl DeviceKey {
    /// Asks the host for the device key's Diffie-Hellman with each of `peers`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the host does not answer 32 bytes.
    pub(crate) async fn for_peers(
        host: &Host,
        public: PublicKeyBytes,
        peers: Vec<PublicKeyBytes>,
    ) -> Result<Self, Code> {
        let mut shared = Vec::with_capacity(peers.len());
        for peer in peers {
            if shared.iter().any(|(known, _)| *known == peer) {
                continue;
            }
            let bits = host.diffie_hellman(&peer).await?;
            shared.push((peer, bits));
        }
        Ok(Self { public, shared })
    }
}

impl Decapsulator for DeviceKey {
    fn public_key(&self) -> &PublicKeyBytes {
        &self.public
    }

    fn diffie_hellman(&self, peer: &PublicKeyBytes) -> Result<Zeroizing<[u8; 32]>, Code> {
        self.shared
            .iter()
            .find(|(known, _)| known == peer)
            .map(|(_, bits)| bits.clone())
            .ok_or(Code::SecretDecryptFailed)
    }
}

/// The `enc` of an HPKE ciphertext whose `enc` starts at `offset`.
#[must_use]
pub(crate) fn enc_at(bytes: &[u8], offset: usize) -> Option<PublicKeyBytes> {
    bytes
        .get(offset..offset.checked_add(PUBLIC_KEY_LEN)?)?
        .try_into()
        .ok()
}

/// The `enc` of a private-vault item wrap (`0x01 0x01 || enc || sealed key`), or `None` for
/// bytes that are not one (the vault refuses them when it opens the wrap).
#[must_use]
pub(crate) fn wrap_enc(wrap: &[u8]) -> Option<PublicKeyBytes> {
    match wrap {
        [FORMAT_V1, SUITE_V1, ..] if wrap.len() == WRAP_LEN => enc_at(wrap, 2),
        _ => None,
    }
}
