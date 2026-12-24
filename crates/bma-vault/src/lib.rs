//! The private vault: client-side encrypted, opened only on a helper (opt-in; the managed vault
//! of slice 104/25 is the default and shares this suite and [`ItemPlain`]).
//!
//! Format version 1, suite HPKE DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM (RFC 9180
//! base mode). The cloud stores only ciphertext, wraps, envelopes and public keys.
//!
//! | Module | Holds |
//! |---|---|
//! | [`item`] | Seal and open an [`ItemPlain`] under its [`ItemKey`] |
//! | [`wrap`] | Wrap an item key to a recipient's HPKE key, and unwrap it |
//! | [`envelope`] | The user vault key's private halves under a passphrase, a device, a recovery key |
//! | [`attest`] | Recipient attestations and the rows a client may re-wrap to |
//! | [`version_sig`] | The writer's signature on each item version, checked before an item is used |
//! | [`hpke`] | RFC 9180 with a [`hpke::Decapsulator`] seam, so a device key can stay in WebCrypto |
//! | [`managed`] | The managed vault (104/25): key hierarchy, entry, envelope, pointer, entry-key certificate |
//!
//! Every refusal is a [`bma_types::Code`]: `X_SECRET_DECRYPT_FAILED` for anything that does not
//! authenticate, `X_SECRET_FORMAT_UNSUPPORTED` for a byte or a cost this reader does not know,
//! `X_SECRET_VALUE_INVALID` for a plaintext outside its rule. No error carries a key, a value or
//! the input it refused.

mod aead;
pub mod attest;
mod b64;
pub mod envelope;
pub mod format;
pub mod hpke;
pub mod item;
pub mod keys;
pub mod managed;
mod ops;
mod plain;
mod plain_json;
mod plain_read;
mod plain_rules;
pub mod random;
pub mod version_sig;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
pub mod wasm;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
pub mod wasm_form;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
pub mod wasm_managed;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
mod wasm_rows;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
mod wasm_vault;
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
mod wasm_written;
pub mod wrap;

pub use attest::{Recipient, RecipientKind, Skipped, TrustedSigners, attest, select_recipients};
pub use item::{ItemAddress, open_item, seal_item};
pub use keys::{ItemKey, RecoveryKey, UserVaultKey, UvkPublic};
pub use ops::{SealedVersion, VaultSetup, set_up_vault, write_version};
pub use plain::{
    Content, ExternalRef, ExternalSource, Injection, ItemBinding, ItemPlain, SecretValue,
};
pub use random::{OsRandom, Random};
pub use version_sig::{sign_version, verify_version};
pub use wrap::{unwrap_item_key, wrap_item_key};
