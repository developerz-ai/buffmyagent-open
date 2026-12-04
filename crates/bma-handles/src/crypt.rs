//! The chunk cipher: AES-256-GCM under a key made when the store opens and held only in memory.
//!
//! Each handle gets its own key, `HKDF-SHA256(master, "bma-handles/v1/key" ‖ id)`, so the chunk
//! counter can be the nonce without two handles ever sharing a (key, nonce) pair. The additional
//! data binds the handle id and the chunk's position: a chunk moved to another handle or another
//! place in its own file fails to open. A restart makes a new master key, so an old file opens
//! under nothing.

use std::fmt;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use bma_types::Code;
use bma_vault::Random;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The bytes GCM adds to each chunk.
pub(crate) const TAG: usize = 16;

const KEY_INFO: &[u8] = b"bma-handles/v1/key";
const AAD_PREFIX: &[u8] = b"bma-handles/v1/chunk";

/// The store's master key. Zeroized on drop; prints a placeholder.
pub(crate) struct MasterKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl MasterKey {
    /// A fresh key from `random`.
    pub(crate) fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        let mut key = Zeroizing::new([0u8; 32]);
        random.fill(&mut key[..])?;
        Ok(Self(key))
    }

    /// The key of the handle `id`.
    pub(crate) fn handle_key(&self, id: &str) -> Result<HandleKey, Code> {
        let mut okm = Zeroizing::new([0u8; 32]);
        let mut info = Vec::with_capacity(KEY_INFO.len() + id.len());
        info.extend_from_slice(KEY_INFO);
        info.extend_from_slice(id.as_bytes());
        Hkdf::<Sha256>::new(None, &self.0[..])
            .expand(&info, &mut okm[..])
            .map_err(|_| Code::BrokerHandleNotFound)?;
        let cipher = Aes256Gcm::new_from_slice(&okm[..]).map_err(|_| Code::BrokerHandleNotFound)?;
        Ok(HandleKey {
            cipher,
            id: id.as_bytes().to_vec(),
        })
    }
}

/// One handle's cipher. The key schedule is zeroized on drop.
pub(crate) struct HandleKey {
    cipher: Aes256Gcm,
    id: Vec<u8>,
}

impl fmt::Debug for HandleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandleKey(..)")
    }
}

impl HandleKey {
    fn nonce(index: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    fn aad(&self, index: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(AAD_PREFIX.len() + self.id.len() + 9);
        aad.extend_from_slice(AAD_PREFIX);
        aad.push(0);
        aad.extend_from_slice(&self.id);
        aad.extend_from_slice(&index.to_be_bytes());
        aad
    }

    /// Seals chunk `index`.
    pub(crate) fn seal(&self, index: u64, plain: &[u8]) -> Result<Vec<u8>, Code> {
        let nonce = Self::nonce(index);
        let nonce = Nonce::<Aes256Gcm>::try_from(&nonce[..]).map_err(|_| Code::HelperBusy)?;
        let aad = self.aad(index);
        self.cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| Code::HelperBusy)
    }

    /// Opens chunk `index`. Any failure reads as an unknown handle.
    pub(crate) fn open(&self, index: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Code> {
        let nonce = Self::nonce(index);
        let nonce =
            Nonce::<Aes256Gcm>::try_from(&nonce[..]).map_err(|_| Code::BrokerHandleNotFound)?;
        let aad = self.aad(index);
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Code::BrokerHandleNotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bma_vault::OsRandom;

    #[test]
    fn a_chunk_opens_only_at_its_place_in_its_handle_under_its_key() {
        let master = MasterKey::generate(&mut OsRandom).unwrap();
        let a = master.handle_key("h_a").unwrap();
        let b = master.handle_key("h_b").unwrap();
        let sealed = a.seal(3, b"body").unwrap();
        assert_eq!(&a.open(3, &sealed).unwrap()[..], b"body");
        assert_eq!(a.open(4, &sealed).unwrap_err(), Code::BrokerHandleNotFound);
        assert_eq!(b.open(3, &sealed).unwrap_err(), Code::BrokerHandleNotFound);
        let other = MasterKey::generate(&mut OsRandom).unwrap();
        let after_restart = other.handle_key("h_a").unwrap();
        assert!(after_restart.open(3, &sealed).is_err());
        assert_eq!(format!("{master:?} {a:?}"), "MasterKey(..) HandleKey(..)");
    }
}
