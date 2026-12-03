//! The three keys of one enrolment: generated once, stored in a [`KeyStore`], read back. Their
//! bytes are held in `Zeroizing` and no type here prints them.

use bma_approval::sealed::MacKey;
use bma_pairing::IdentityKey;
use bma_types::Code;
use bma_vault::hpke::KeyPair;
use zeroize::Zeroizing;

use crate::keystore::KeyStore;

/// The three key kinds of an enrolment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Signs REST calls.
    Identity,
    /// Opens wraps and sealed messages.
    Vault,
    /// MACs the trust files.
    FileMac,
}

/// `<org>/<helper>/<kind>`.
#[must_use]
pub fn account(org: &str, helper: &str, kind: KeyKind) -> String {
    let kind = match kind {
        KeyKind::Identity => "identity",
        KeyKind::Vault => "vault",
        KeyKind::FileMac => "filemac",
    };
    format!("{org}/{helper}/{kind}")
}

/// An enrolment's key bytes, generated once, stored, read back. Prints nothing.
pub struct KeyMaterial {
    identity: Zeroizing<[u8; 32]>,
    vault: Zeroizing<[u8; 32]>,
    filemac: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial(..)")
    }
}

fn random32() -> Result<Zeroizing<[u8; 32]>, Code> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Code::HelperKeystoreUnavailable)?;
    Ok(bytes)
}

/// Draws scalars until one is a valid key for `valid` (a draw past the curve order is redrawn).
fn scalar(valid: impl Fn(&[u8; 32]) -> bool) -> Result<Zeroizing<[u8; 32]>, Code> {
    loop {
        let bytes = random32()?;
        if valid(&bytes) {
            return Ok(bytes);
        }
    }
}

/// The usable keys of one enrolment.
pub struct EnrolmentKeys {
    /// Signs REST calls.
    pub identity: IdentityKey,
    /// The vault key pair.
    pub vault: KeyPair,
    /// The trust files' MAC key.
    pub filemac: MacKey,
}

impl KeyMaterial {
    /// Fresh keys from the system's random source.
    ///
    /// # Errors
    ///
    /// The random source failed.
    pub fn generate() -> Result<Self, Code> {
        Ok(Self {
            identity: scalar(|bytes| IdentityKey::from_bytes(bytes).is_some())?,
            vault: scalar(|bytes| KeyPair::from_secret_bytes(bytes).is_ok())?,
            filemac: random32()?,
        })
    }

    /// Writes the three keys of `org`/`helper` to `store`.
    ///
    /// # Errors
    ///
    /// The store refused.
    pub fn store(&self, store: &dyn KeyStore, org: &str, helper: &str) -> Result<(), Code> {
        store.put(&account(org, helper, KeyKind::Identity), &*self.identity)?;
        store.put(&account(org, helper, KeyKind::Vault), &*self.vault)?;
        store.put(&account(org, helper, KeyKind::FileMac), &*self.filemac)
    }

    /// Reads the three keys of `org`/`helper`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEYSTORE_UNAVAILABLE` for a store that refused, `X_HELPER_ENROLMENT_INVALID`
    /// for a missing or malformed key.
    pub fn load(store: &dyn KeyStore, org: &str, helper: &str) -> Result<Self, Code> {
        let read = |kind| -> Result<Zeroizing<[u8; 32]>, Code> {
            let bytes = store
                .get(&account(org, helper, kind))?
                .ok_or(Code::HelperEnrolmentInvalid)?;
            let array: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Code::HelperEnrolmentInvalid)?;
            Ok(Zeroizing::new(array))
        };
        Ok(Self {
            identity: read(KeyKind::Identity)?,
            vault: read(KeyKind::Vault)?,
            filemac: read(KeyKind::FileMac)?,
        })
    }

    /// Removes the three keys (`unenroll`, a denied pairing).
    ///
    /// # Errors
    ///
    /// The store refused.
    pub fn delete(store: &dyn KeyStore, org: &str, helper: &str) -> Result<(), Code> {
        for kind in [KeyKind::Identity, KeyKind::Vault, KeyKind::FileMac] {
            store.delete(&account(org, helper, kind))?;
        }
        Ok(())
    }

    /// The usable keys.
    ///
    /// # Errors
    ///
    /// `X_HELPER_ENROLMENT_INVALID` for bytes that are not a key.
    pub fn keys(&self) -> Result<EnrolmentKeys, Code> {
        Ok(EnrolmentKeys {
            identity: IdentityKey::from_bytes(&self.identity)
                .ok_or(Code::HelperEnrolmentInvalid)?,
            vault: KeyPair::from_secret_bytes(&*self.vault)
                .map_err(|_| Code::HelperEnrolmentInvalid)?,
            filemac: MacKey::new(*self.filemac),
        })
    }
}
