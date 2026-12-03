//! What a browser write or re-wrap hands back: [`Written`].

use wasm_bindgen::prelude::*;

use crate::wasm::js_value;

/// What a write or a re-wrap produced: the wraps for the accepted rows in their order, and the
/// rows skipped with why. A write also carries the ciphertext and the writer's signature.
#[wasm_bindgen]
pub struct Written {
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) signer: Vec<u8>,
    pub(crate) own_wrap: Vec<u8>,
    pub(crate) wraps: Vec<Vec<u8>>,
    pub(crate) accepted: Vec<u32>,
    pub(crate) skipped: Vec<u32>,
    pub(crate) reasons: Vec<String>,
}

#[wasm_bindgen]
impl Written {
    /// The item ciphertext (empty for a re-wrap).
    #[must_use]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
    /// The writer's signature over the version (empty for a re-wrap).
    #[must_use]
    pub fn signature(&self) -> Vec<u8> {
        self.signature.clone()
    }
    /// The writer's signing public key (empty for a re-wrap).
    #[must_use]
    pub fn signer(&self) -> Vec<u8> {
        self.signer.clone()
    }
    /// The vault's own wrap (empty for a re-wrap).
    #[must_use]
    pub fn own_wrap(&self) -> Vec<u8> {
        self.own_wrap.clone()
    }
    /// One wrap per accepted row: `wraps()[i]` belongs to row `accepted()[i]`.
    #[must_use]
    pub fn wraps(&self) -> Vec<js_value::Bytes> {
        self.wraps.iter().cloned().map(js_value::Bytes).collect()
    }
    /// The indexes of the rows wrapped to.
    #[must_use]
    pub fn accepted(&self) -> Vec<u32> {
        self.accepted.clone()
    }
    /// The indexes of the rows skipped, to report.
    #[must_use]
    pub fn skipped(&self) -> Vec<u32> {
        self.skipped.clone()
    }
    /// Why each skipped row was skipped: `unattested`, `unknown_signer`, `bad_signature` or `revoked`.
    #[must_use]
    pub fn reasons(&self) -> Vec<String> {
        self.reasons.clone()
    }
}

/// A result with nothing in it yet.
pub(crate) fn empty() -> Written {
    Written {
        ciphertext: Vec::new(),
        signature: Vec::new(),
        signer: Vec::new(),
        own_wrap: Vec::new(),
        wraps: Vec::new(),
        accepted: Vec::new(),
        skipped: Vec::new(),
        reasons: Vec::new(),
    }
}
