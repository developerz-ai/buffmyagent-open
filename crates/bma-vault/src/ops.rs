//! The operations of the private vault that combine the parts: setting a vault up and writing
//! an item version. Each runs on an unlocked client. What the server then does (store, delete
//! the old version, delete a revoked helper's wraps) is the app's (slices 104/14 and 16).

use bma_types::Code;

use crate::envelope::{self, KdfCost};
use crate::hpke::PublicKeyBytes;
use crate::item::{ItemAddress, seal_item};
use crate::keys::{ItemKey, RecoveryKey, UserVaultKey};
use crate::plain::ItemPlain;
use crate::random::Random;
use crate::version_sig::sign_version;
use crate::wrap::wrap_item_key;

/// A new vault: the key, its three envelopes, and the recovery key to show once.
pub struct VaultSetup {
    /// The user vault key, unlocked on this client.
    pub uvk: UserVaultKey,
    /// Shown to the person once, never stored by us.
    pub recovery: RecoveryKey,
    /// Opens with the passphrase.
    pub passphrase_envelope: Vec<u8>,
    /// Opens with this device's key.
    pub device_envelope: Vec<u8>,
    /// Opens with the recovery key.
    pub recovery_envelope: Vec<u8>,
}

/// Sets up a vault for a passphrase on a device. No escrow: with the passphrase and the recovery
/// key both lost, the vault cannot be read.
///
/// # Errors
///
/// `X_SECRET_PASSPHRASE_WEAK` under 12 characters, `X_SECRET_VALUE_INVALID` when `device` is not
/// a P-256 point, or as [`Random::fill`].
pub fn set_up_vault(
    passphrase: &str,
    device: &PublicKeyBytes,
    random: &mut dyn Random,
) -> Result<VaultSetup, Code> {
    envelope::check_passphrase(passphrase)?;
    let uvk = UserVaultKey::generate(random)?;
    let recovery = RecoveryKey::generate(random)?;
    Ok(VaultSetup {
        passphrase_envelope: envelope::seal_passphrase(&uvk, passphrase, KdfCost::DEFAULT, random)?,
        device_envelope: envelope::seal_device(&uvk, device, random)?,
        recovery_envelope: envelope::seal_recovery(&uvk, &recovery, random)?,
        uvk,
        recovery,
    })
}

/// One sealed item version, its writer's signature and its wraps, in the order of the
/// recipients given.
pub struct SealedVersion {
    /// The item ciphertext.
    pub ciphertext: Vec<u8>,
    /// The writer's signing public key.
    pub signer: PublicKeyBytes,
    /// The writer's signature over the version ([`crate::version_sig`]).
    pub signature: Vec<u8>,
    /// One wrap per recipient.
    pub wraps: Vec<Vec<u8>>,
}

/// Writes an item version: a new item key, the sealed plaintext signed by `writer`, and a wrap
/// to each recipient.
/// Rotating a value is the same call with the next version and the attested recipients
/// ([`crate::select_recipients`]).
///
/// # Errors
///
/// As [`seal_item`] and [`wrap_item_key`].
pub fn write_version(
    writer: &UserVaultKey,
    address: &ItemAddress,
    plain: &ItemPlain,
    recipients: &[PublicKeyBytes],
    random: &mut dyn Random,
) -> Result<SealedVersion, Code> {
    let key = ItemKey::generate(random)?;
    let ciphertext = seal_item(address, plain, &key, random)?;
    let wraps = recipients
        .iter()
        .map(|recipient| wrap_item_key(address, &key, recipient, random))
        .collect::<Result<_, _>>()?;
    Ok(SealedVersion {
        signer: writer.public().signing,
        signature: sign_version(writer, address, &ciphertext)?,
        ciphertext,
        wraps,
    })
}
