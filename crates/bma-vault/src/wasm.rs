//! Browser bindings, in the wasm32 build only. The browser holds handles, never key bytes: a
//! [`VaultHandle`] keeps the unlocked user vault key inside WebAssembly memory, and no function
//! returns a key or a value. A secret passed in (passphrase, value, shared secret, recovery text)
//! is taken as an owned buffer and wiped when dropped. The one secret that leaves is the recovery text, shown once, as
//! bytes the page can zero after showing them (a JS string cannot be wiped).
//!
//! The device key stays in WebCrypto as a non-extractable ECDH key. `deriveBits` is
//! asynchronous, so the page runs it first: [`device_envelope_enc`] gives the envelope's
//! ephemeral key, `deriveBits(deviceKey, enc)` gives the shared secret, and
//! [`VaultHandle::unlock_device`] feeds that into the HPKE key schedule.

use std::str::FromStr;

use bma_types::{Code, ItemId, OrgId};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::envelope;
use crate::format::PUBLIC_KEY_LEN;
use crate::hpke::{Decapsulator, PublicKeyBytes, check_public_key};
use crate::item::ItemAddress;
use crate::keys::{RecoveryKey, UvkPublic};
use crate::ops;
use crate::random::OsRandom;
pub use crate::wasm_vault::VaultHandle;
pub use crate::wasm_written::Written;

pub(crate) fn refuse(code: Code) -> JsError {
    JsError::new(code.as_str())
}

pub(crate) fn key(bytes: &[u8]) -> Result<PublicKeyBytes, JsError> {
    check_public_key(bytes).map_err(refuse)
}

pub(crate) fn uvk_public(hpke: &[u8], signing: &[u8]) -> Result<UvkPublic, JsError> {
    Ok(UvkPublic {
        hpke: key(hpke)?,
        signing: key(signing)?,
    })
}

pub(crate) fn address(org: &str, item: &str, version: u64) -> Result<ItemAddress, JsError> {
    let org = OrgId::from_str(org).map_err(|_| refuse(Code::SecretValueInvalid))?;
    let item = ItemId::from_str(item).map_err(|_| refuse(Code::SecretValueInvalid))?;
    Ok(ItemAddress { org, item, version })
}

/// A Diffie-Hellman the page already ran with WebCrypto, for one peer.
pub(crate) struct PrecomputedDh {
    pub(crate) public: PublicKeyBytes,
    pub(crate) peer: PublicKeyBytes,
    pub(crate) shared: Zeroizing<[u8; 32]>,
}

impl Decapsulator for PrecomputedDh {
    fn public_key(&self) -> &PublicKeyBytes {
        &self.public
    }

    fn diffie_hellman(&self, peer: &PublicKeyBytes) -> Result<Zeroizing<[u8; 32]>, Code> {
        (peer == &self.peer)
            .then(|| self.shared.clone())
            .ok_or(Code::SecretDecryptFailed)
    }
}

/// The ephemeral public key inside a device envelope, for `deriveBits`.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` or `X_SECRET_DECRYPT_FAILED` for bytes that are not one.
#[wasm_bindgen]
pub fn device_envelope_enc(envelope: &[u8]) -> Result<Vec<u8>, JsError> {
    match envelope {
        [0x01, 0x02, rest @ ..] if rest.len() > PUBLIC_KEY_LEN => {
            Ok(rest[..PUBLIC_KEY_LEN].to_vec())
        }
        [0x01, 0x02, ..] => Err(refuse(Code::SecretDecryptFailed)),
        _ => Err(refuse(Code::SecretFormatUnsupported)),
    }
}

/// A new vault's parts. Each getter hands its part over once.
#[wasm_bindgen]
pub struct VaultSetupHandle {
    inner: Option<ops::VaultSetup>,
    recovery_shown: bool,
}

#[wasm_bindgen]
impl VaultSetupHandle {
    /// Sets up a vault for a passphrase and this browser's device public key.
    ///
    /// # Errors
    ///
    /// `X_SECRET_PASSPHRASE_WEAK`, `X_SECRET_VALUE_INVALID`, `X_SECRET_SOURCE_UNAVAILABLE`.
    #[wasm_bindgen(constructor)]
    pub fn new(passphrase: String, device_public: &[u8]) -> Result<VaultSetupHandle, JsError> {
        let passphrase = Zeroizing::new(passphrase);
        let setup =
            ops::set_up_vault(&passphrase, &key(device_public)?, &mut OsRandom).map_err(refuse)?;
        Ok(Self {
            inner: Some(setup),
            recovery_shown: false,
        })
    }

    /// The three envelopes, passphrase then device then recovery, for the server to store.
    #[must_use]
    pub fn envelopes(&self) -> Vec<js_value::Bytes> {
        self.inner.as_ref().map_or_else(Vec::new, |setup| {
            [
                &setup.passphrase_envelope,
                &setup.device_envelope,
                &setup.recovery_envelope,
            ]
            .into_iter()
            .map(|bytes| js_value::Bytes(bytes.clone()))
            .collect()
        })
    }

    /// The recovery key as ASCII bytes, once: later calls answer nothing. Zero the array after
    /// showing it.
    #[must_use]
    pub fn take_recovery_text(&mut self) -> Vec<u8> {
        if std::mem::replace(&mut self.recovery_shown, true) {
            return Vec::new();
        }
        self.inner
            .as_ref()
            // Moved out, not copied. The binding's glue copies it into JS and frees the buffer
            // without wiping it: that one copy is the cost of showing the key at all.
            .map(|setup| std::mem::take(&mut *setup.recovery.to_display()).into_bytes())
            .unwrap_or_default()
    }

    /// The unlocked vault. The setup handle is empty afterwards.
    ///
    /// # Errors
    ///
    /// `X_SECRET_LOCKED` when it was taken already.
    pub fn take_vault(&mut self) -> Result<VaultHandle, JsError> {
        let setup = self
            .inner
            .take()
            .ok_or_else(|| refuse(Code::SecretLocked))?;
        Ok(VaultHandle::from_uvk(setup.uvk))
    }
}

/// Plain byte arrays for the JS side.
pub mod js_value {
    use wasm_bindgen::prelude::*;

    /// One byte string.
    #[wasm_bindgen]
    pub struct Bytes(pub(crate) Vec<u8>);

    #[wasm_bindgen]
    impl Bytes {
        /// The bytes.
        #[must_use]
        pub fn bytes(&self) -> Vec<u8> {
            self.0.clone()
        }
    }
}

/// Reads a typed recovery key, for "recover".
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` for text that is not a recovery key, or a wrong one.
#[wasm_bindgen]
pub fn recover(
    envelope: &[u8],
    recovery_text: String,
    hpke: &[u8],
    signing: &[u8],
) -> Result<VaultHandle, JsError> {
    let recovery_text = Zeroizing::new(recovery_text);
    let recovery = RecoveryKey::parse(&recovery_text).map_err(refuse)?;
    let uvk = envelope::open_recovery(envelope, &recovery, &uvk_public(hpke, signing)?)
        .map_err(refuse)?;
    Ok(VaultHandle::from_uvk(uvk))
}
