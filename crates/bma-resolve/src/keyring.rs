//! How an executor opens a sealed item. The helper opens a private-vault item with its own vault
//! key; the sidecar opens only managed envelopes, under rules only the managed vault knows (the
//! active pointer and the key store, slice 104/25). So the keyring opens the item: it does not
//! hand out a key.

use bma_types::Code;
use bma_vault::hpke::{Decapsulator, PublicKeyBytes};
use bma_vault::managed::SignedGates;
use bma_vault::{
    ItemAddress, ItemPlain, TrustedSigners, open_item, unwrap_item_key, verify_version,
};

/// Which vault sealed an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultKind {
    /// The private vault (slice 104/06): opens only on a helper.
    Private,
    /// The managed vault (slice 104/25): opens only in the sidecar.
    Managed,
}

/// One sealed item version, as the executor receives it inside the request. The executor never
/// fetches an item from a database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedItem {
    /// Org, item and version: bound into the ciphertext and the wrap.
    pub address: ItemAddress,
    /// Which vault sealed it.
    pub vault: VaultKind,
    /// The item ciphertext (private), or the managed envelope (managed).
    pub ciphertext: Vec<u8>,
    /// Private: the item key, wrapped to this executor. Managed: ignored. A managed data key is
    /// never taken from the request; it is read from the key store at the path the pointer names.
    pub wrap: Vec<u8>,
    /// Private: the writer's signing public key. Managed: ignored.
    pub signer: PublicKeyBytes,
    /// Private: the writer's signature over this version (`bma_vault::version_sig`). Managed:
    /// ignored.
    pub signature: Vec<u8>,
}

/// One item, opened for one call. `Debug` leaves the value out (as [`ItemPlain`]'s does).
#[derive(Debug)]
pub struct Opened {
    /// The plaintext: the value, its sealed binding, injection and tags.
    pub plain: ItemPlain,
    /// The gates sealed with a managed secret, which the app cannot lower (104/25 step 14).
    /// `None` for a private item and for a managed one without them.
    pub signed_gates: Option<SignedGates>,
    /// SHA-256 of each browser extension key a managed value may be released to. Empty: off.
    pub extension_keys_sha256: Vec<String>,
}

/// Opens one sealed item, after checking who wrote it. A wrap proves nothing about its author,
/// so an implementation authenticates the version before it opens anything.
pub trait Keyring {
    /// Opens `item`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_REQUIRED` when this executor cannot open that vault at all,
    /// `X_SECRET_DECRYPT_FAILED` when the writer is not trusted or the item does not open, and
    /// for a managed item `X_SECRET_REVOKED` when it is not the active version.
    fn open(&self, item: &SealedItem) -> Result<Opened, Code>;
}

/// The helper's keyring: its vault key, which never leaves the OS keystore except into this,
/// and the writers' signing keys it pinned at enrolment (slice 105/04), never read from the
/// cloud.
pub struct HelperKeyring<'a> {
    vault_key: &'a dyn Decapsulator,
    writers: &'a TrustedSigners,
}

impl<'a> HelperKeyring<'a> {
    /// A keyring over the helper's vault key and its pinned writers.
    #[must_use]
    pub fn new(vault_key: &'a dyn Decapsulator, writers: &'a TrustedSigners) -> Self {
        Self { vault_key, writers }
    }
}

impl Keyring for HelperKeyring<'_> {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        match item.vault {
            // A helper cannot open a managed envelope: the person re-enters the value into the
            // private vault before the app routes that connection to a helper.
            VaultKind::Managed => Err(Code::SecretDecryptFailed),
            VaultKind::Private => {
                verify_version(
                    &item.address,
                    &item.ciphertext,
                    &item.signer,
                    &item.signature,
                    self.writers,
                )?;
                let key = unwrap_item_key(&item.address, &item.wrap, self.vault_key)?;
                Ok(Opened {
                    plain: open_item(&item.address, &item.ciphertext, &key)?,
                    signed_gates: None,
                    extension_keys_sha256: Vec::new(),
                })
            }
        }
    }
}

/// The managed vault, as the resolver sees it (`bma-managed` implements it, slice 104/25).
pub trait ManagedKeys {
    /// Opens a managed envelope: `item.ciphertext` is the envelope and `item.address` its org,
    /// secret and version. The envelope must be the active version of its secret, and it opens
    /// under the data key the key store holds for it. Only the sidecar writes the key store, so
    /// an envelope that authenticates under that key was sealed by a sidecar: that is the writer
    /// check.
    ///
    /// # Errors
    ///
    /// `X_SECRET_REVOKED` for any version but the active one, `X_SECRET_DECRYPT_FAILED` for
    /// another org's envelope or one that does not open, `X_SECRET_SOURCE_UNAVAILABLE` when the
    /// key service does not answer, `X_HELPER_BUSY` over its rate limits.
    fn open_managed(&self, item: &SealedItem) -> Result<Opened, Code>;
}

/// The sidecar's keyring: managed items only.
pub struct SidecarKeyring<'a> {
    managed: &'a dyn ManagedKeys,
}

impl<'a> SidecarKeyring<'a> {
    /// A keyring over the managed vault.
    #[must_use]
    pub fn new(managed: &'a dyn ManagedKeys) -> Self {
        Self { managed }
    }
}

impl Keyring for SidecarKeyring<'_> {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        match item.vault {
            VaultKind::Private => Err(Code::HelperRequired),
            VaultKind::Managed => self.managed.open_managed(item),
        }
    }
}
