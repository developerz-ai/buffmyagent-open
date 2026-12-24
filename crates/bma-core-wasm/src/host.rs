//! What the host (the extension's service worker, or a test page) passes in: the time, the
//! device key's Diffie-Hellman, and the consumed-nonce store. The core reads no clock, storage or
//! key of its own (104/23 point 6).
//!
//! ```js
//! const host = {
//!   now: () => Date.now(),                    // Unix milliseconds
//!   deriveBits: (enc) => crypto.subtle.deriveBits(
//!     { name: "ECDH", public: await importPublic(enc) }, deviceKey, 256),
//!   nonces: {                                 // chrome.storage.local in the extension
//!     persistent: true,                       // survives a restart and an update
//!     has: async (keys) => keys.some(seen),   // true when any key was consumed
//!     put: async (keys, until) => record(keys, until),
//!   },
//! };
//! ```
//!
//! The nonce store keeps a used approval used. One that forgets when the browser restarts or the
//! extension updates (`chrome.storage.session`) would let an approval release its call again, so
//! the host states that its store persists; without that no call with an approval runs.

use bma_types::Code;
use js_sys::{Array, Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    /// The host object handed to [`Core::new`](crate::Core::new).
    pub type Host;

    /// Unix milliseconds.
    #[wasm_bindgen(method, structural, catch)]
    fn now(this: &Host) -> Result<f64, JsValue>;

    /// ECDH of the non-extractable device key with `enc` (65 bytes, uncompressed SEC1): a
    /// promise of the 32-byte x coordinate.
    #[wasm_bindgen(method, structural, catch, js_name = deriveBits)]
    fn derive_bits(this: &Host, enc: &Uint8Array) -> Result<Promise, JsValue>;

    /// The consumed-nonce store.
    #[wasm_bindgen(method, structural, getter)]
    fn nonces(this: &Host) -> NonceStore;

    /// `has(keys)`: a promise of `true` when any key was consumed. `put(keys, until)`: records
    /// them until the Unix second `until`.
    /// `persistent`: `true` when the records outlive the browser and the extension's version.
    pub type NonceStore;

    #[wasm_bindgen(method, structural, getter)]
    fn persistent(this: &NonceStore) -> JsValue;

    #[wasm_bindgen(method, structural, catch)]
    fn has(this: &NonceStore, keys: &Array) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, structural, catch)]
    fn put(this: &NonceStore, keys: &Array, until: f64) -> Result<Promise, JsValue>;
}

impl Host {
    /// Unix milliseconds, from the host. A host that cannot answer reads as the start of time,
    /// so every request is refused as expired, never admitted.
    pub(crate) fn unix_millis(&self) -> u64 {
        self.now()
            .ok()
            .filter(|ms| ms.is_finite() && *ms >= 0.0)
            .map_or(0, |ms| ms as u64)
    }

    /// The device key's Diffie-Hellman with `peer`. The 32 bytes are copied into wasm memory
    /// and the host's buffer is overwritten.
    pub(crate) async fn diffie_hellman(&self, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, Code> {
        let promise = self
            .derive_bits(&Uint8Array::from(peer))
            .map_err(|_| Code::SecretDecryptFailed)?;
        let bits = JsFuture::from(promise)
            .await
            .map_err(|_| Code::SecretDecryptFailed)?;
        let view = Uint8Array::new(&bits);
        let mut shared = Zeroizing::new([0u8; 32]);
        if view.length() != 32 {
            return Err(Code::SecretDecryptFailed);
        }
        view.copy_to(shared.as_mut_slice());
        view.fill(0, 0, 32);
        Ok(shared)
    }

    /// True when the host states that its nonce store persists. Anything but `true` is no.
    pub(crate) fn remembers(&self) -> bool {
        self.nonces().persistent().as_bool() == Some(true)
    }

    /// True when any of `keys` was consumed. A store that fails answers true: nothing proves the
    /// key unused.
    pub(crate) async fn consumed(&self, keys: &[String]) -> bool {
        let keys: Array = keys.iter().map(|key| JsValue::from_str(key)).collect();
        let Ok(promise) = self.nonces().has(&keys) else {
            return true;
        };
        JsFuture::from(promise)
            .await
            .map_or(true, |seen| seen.as_bool() != Some(false))
    }

    /// Records `keys` until the Unix second `until`.
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_REPLAYED` when the store does not take them: nothing proves the keys
    /// spent, so the call is not sent.
    pub(crate) async fn consume(&self, keys: &[String], until: u64) -> Result<(), Code> {
        let keys: Array = keys.iter().map(|key| JsValue::from_str(key)).collect();
        let promise = self
            .nonces()
            .put(&keys, until as f64)
            .map_err(|_| Code::BrokerRequestReplayed)?;
        JsFuture::from(promise)
            .await
            .map(drop)
            .map_err(|_| Code::BrokerRequestReplayed)
    }
}
