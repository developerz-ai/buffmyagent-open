//! How an executor gets an item key. The helper opens a private-vault wrap with its own vault
//! key; the sidecar opens only managed items, through the key service (slice 104/25).

use bma_types::Code;
use bma_vault::hpke::{Decapsulator, PublicKeyBytes};
use bma_vault::{ItemAddress, ItemKey, TrustedSigners, unwrap_item_key, verify_version};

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
    /// The item ciphertext.
    pub ciphertext: Vec<u8>,
    /// The item key, wrapped to this executor (private) or the managed envelope's wrapped data
    /// key (managed).
    pub wrap: Vec<u8>,
    /// The writer's signing public key.
    pub signer: PublicKeyBytes,
    /// The writer's signature over this version (`bma_vault::version_sig`).
    pub signature: Vec<u8>,
}

/// Gives the key of one sealed item, after checking who wrote it. A wrap proves nothing about
/// its author, so an implementation authenticates the version before it hands out a key.
pub trait Keyring {
    /// The item key of `item`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_REQUIRED` when this executor cannot open that vault at all,
    /// `X_SECRET_DECRYPT_FAILED` when the writer is not trusted or the wrap does not open.
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code>;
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
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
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
                unwrap_item_key(&item.address, &item.wrap, self.vault_key)
            }
        }
    }
}

/// The key service seam of the managed vault (slice 104/25 implements it).
pub trait ManagedKeys {
    /// Unwraps the data key of a managed item, after checking that a writer the managed vault
    /// trusts sealed it: the cloud can seal to the sidecar too, so the wrap alone proves nothing.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` for an untrusted writer, a refusal of the key service, or a wrap
    /// that does not open.
    fn data_key(&self, item: &SealedItem) -> Result<ItemKey, Code>;
}

/// The sidecar's keyring: managed items only.
pub struct SidecarKeyring<'a> {
    managed: &'a dyn ManagedKeys,
}

impl<'a> SidecarKeyring<'a> {
    /// A keyring over the key service.
    #[must_use]
    pub fn new(managed: &'a dyn ManagedKeys) -> Self {
        Self { managed }
    }
}

impl Keyring for SidecarKeyring<'_> {
    fn item_key(&self, item: &SealedItem) -> Result<ItemKey, Code> {
        match item.vault {
            VaultKind::Private => Err(Code::HelperRequired),
            VaultKind::Managed => self.managed.data_key(item),
        }
    }
}
