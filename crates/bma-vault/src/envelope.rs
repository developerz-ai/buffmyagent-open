//! Envelopes: the private halves of a user vault key, sealed three ways.
//!
//! | Kind | Byte | Bytes after `0x01, kind` | Key |
//! |---|---|---|---|
//! | Passphrase | `0x01` | salt (16), m KiB, t, p (u32 big endian each), nonce (12), ciphertext | HKDF(Argon2id(passphrase, salt), "bma-vault/v1/uvk") |
//! | Device | `0x02` | HPKE `enc` (65), ciphertext | HPKE to the device public key |
//! | Recovery | `0x03` | nonce (12), ciphertext | HKDF(recovery key, "bma-vault/v1/recovery") |
//!
//! The AAD (and the device envelope's HPKE `info`) is the JCS of
//! `{"ctx":"bma-vault/v1/envelope","kind":…,"uvk":<fingerprint>}`, and an opened key must have
//! exactly the public halves the caller expected: an envelope swapped in from another key fails.

use argon2::{Algorithm, Argon2, Params, Version};
use bma_types::Code;
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::aead;
use crate::format::{ContextValue, FORMAT_V1, NONCE_LEN, PUBLIC_KEY_LEN, context};
use crate::hpke::{self, Decapsulator, PublicKeyBytes};
use crate::keys::{RecoveryKey, UserVaultKey, UvkPublic};
use crate::random::{Random, array};

const PASSPHRASE: u8 = 0x01;
const DEVICE: u8 = 0x02;
const RECOVERY: u8 = 0x03;
const SALT_LEN: usize = 16;

/// The shortest passphrase a vault is set up with, in characters. The strength score is the
/// client's check (zxcvbn 3 or more, slice 104/15); this is the floor no client can skip.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Argon2id cost. Writers use [`KdfCost::DEFAULT`]; readers refuse less than
/// [`KdfCost::FLOOR`] and more than [`KdfCost::CEILING`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfCost {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes.
    pub passes: u32,
    /// Lanes.
    pub lanes: u32,
}

impl KdfCost {
    /// m = 64 MiB, t = 3, p = 1.
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };
    /// m = 32 MiB, t = 2, p = 1: an envelope below it is a downgrade.
    pub const FLOOR: Self = Self {
        memory_kib: 32 * 1024,
        passes: 2,
        lanes: 1,
    };
    /// m = 1 GiB, t = 10, p = 4: an envelope above it would make every unlock a denial of service.
    pub const CEILING: Self = Self {
        memory_kib: 1024 * 1024,
        passes: 10,
        lanes: 4,
    };

    fn admitted(self) -> bool {
        (Self::FLOOR.memory_kib..=Self::CEILING.memory_kib).contains(&self.memory_kib)
            && (Self::FLOOR.passes..=Self::CEILING.passes).contains(&self.passes)
            && (Self::FLOOR.lanes..=Self::CEILING.lanes).contains(&self.lanes)
    }
}

fn aad(kind: &str, uvk: &UvkPublic) -> Result<Vec<u8>, Code> {
    context(&[
        ("ctx", ContextValue::Text("bma-vault/v1/envelope")),
        ("kind", ContextValue::Text(kind)),
        ("uvk", ContextValue::Text(&uvk.fingerprint())),
    ])
}

fn hkdf(ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, Code> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out[..])
        .map_err(|_| Code::SecretValueInvalid)?;
    Ok(out)
}

fn master_key(passphrase: &[u8], salt: &[u8], cost: KdfCost) -> Result<Zeroizing<[u8; 32]>, Code> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|_| Code::SecretFormatUnsupported)?;
    let mut master = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut master[..])
        .map_err(|_| Code::SecretDecryptFailed)?;
    hkdf(&master[..], b"bma-vault/v1/uvk")
}

/// The key an envelope held, if its public halves are the ones expected.
fn expect(secret: &[u8], expected: &UvkPublic) -> Result<UserVaultKey, Code> {
    let uvk = UserVaultKey::from_secret_bytes(secret)?;
    (uvk.public() == *expected)
        .then_some(uvk)
        .ok_or(Code::SecretDecryptFailed)
}

/// Splits `0x01, kind, rest` and refuses another format or kind.
fn body(bytes: &[u8], kind: u8) -> Result<&[u8], Code> {
    match bytes {
        [FORMAT_V1, found, rest @ ..] if *found == kind => Ok(rest),
        [FORMAT_V1, _, ..] | [_, _, ..] => Err(Code::SecretFormatUnsupported),
        _ => Err(Code::SecretDecryptFailed),
    }
}

/// The passphrase in Unicode NFC, so a passphrase typed as NFD on one system and NFC on another
/// is one key. Zeroized when dropped; sized up front so no growth leaves a copy behind.
fn normalized(passphrase: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(passphrase.len() * 3));
    out.extend(passphrase.nfc());
    out
}

/// Checks a passphrase against the floor for setting up a vault or changing its passphrase.
///
/// # Errors
///
/// `X_SECRET_PASSPHRASE_WEAK` under [`MIN_PASSPHRASE_CHARS`] characters.
pub fn check_passphrase(passphrase: &str) -> Result<(), Code> {
    (normalized(passphrase).chars().count() >= MIN_PASSPHRASE_CHARS)
        .then_some(())
        .ok_or(Code::SecretPassphraseWeak)
}

/// Seals a user vault key under a passphrase at `cost`.
///
/// # Errors
///
/// `X_SECRET_PASSPHRASE_WEAK` for a short passphrase, `X_SECRET_FORMAT_UNSUPPORTED` for a cost
/// outside the floor and ceiling, or as [`Random::fill`].
pub fn seal_passphrase(
    uvk: &UserVaultKey,
    passphrase: &str,
    cost: KdfCost,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    check_passphrase(passphrase)?;
    if !cost.admitted() {
        return Err(Code::SecretFormatUnsupported);
    }
    let salt: [u8; SALT_LEN] = array(random)?;
    let nonce: [u8; NONCE_LEN] = array(random)?;
    let key = master_key(normalized(passphrase).as_bytes(), &salt, cost)?;
    let sealed = aead::seal(
        &key[..],
        &nonce,
        &aad("passphrase", &uvk.public())?,
        &uvk.secret_bytes()[..],
    )?;
    Ok([
        &[FORMAT_V1, PASSPHRASE][..],
        &salt,
        &cost.memory_kib.to_be_bytes(),
        &cost.passes.to_be_bytes(),
        &cost.lanes.to_be_bytes(),
        &nonce,
        &sealed,
    ]
    .concat())
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, Code> {
    bytes
        .get(at..at + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(Code::SecretDecryptFailed)
}

/// Opens a passphrase envelope. The cost is read from the envelope and checked first, so a
/// downgraded envelope is refused before any work is done for it.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for an unknown byte or a cost outside the floor and ceiling,
/// `X_SECRET_DECRYPT_FAILED` for a wrong passphrase or an envelope of another key.
pub fn open_passphrase(
    envelope: &[u8],
    passphrase: &str,
    expected: &UvkPublic,
) -> Result<UserVaultKey, Code> {
    let rest = body(envelope, PASSPHRASE)?;
    let cost = KdfCost {
        memory_kib: read_u32(rest, SALT_LEN)?,
        passes: read_u32(rest, SALT_LEN + 4)?,
        lanes: read_u32(rest, SALT_LEN + 8)?,
    };
    if !cost.admitted() {
        return Err(Code::SecretFormatUnsupported);
    }
    let salt = rest.get(..SALT_LEN).ok_or(Code::SecretDecryptFailed)?;
    let after = rest.get(SALT_LEN + 12..).ok_or(Code::SecretDecryptFailed)?;
    let (nonce, sealed) = after
        .split_at_checked(NONCE_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    let key = master_key(normalized(passphrase).as_bytes(), salt, cost)?;
    let secret = aead::open(&key[..], nonce, &aad("passphrase", expected)?, sealed)?;
    expect(&secret, expected)
}

/// Seals a user vault key to a device's HPKE public key.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when `device` is not a P-256 point, or as [`Random::fill`].
pub fn seal_device(
    uvk: &UserVaultKey,
    device: &PublicKeyBytes,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let info = aad("device", &uvk.public())?;
    let (enc, sealed) = hpke::seal(device, &info, &[], &uvk.secret_bytes()[..], random)?;
    Ok([&[FORMAT_V1, DEVICE][..], &enc, &sealed].concat())
}

/// Opens a device envelope with the device's key.
///
/// `expected` must be the user vault key's public halves as this device pinned them when it was
/// enrolled, never what the cloud serves now: anyone can seal a key of their own to a device's
/// public key, and a device that took the expected key from the cloud would unlock that one and
/// wrap every new item to it. (A passphrase or recovery envelope cannot be forged that way.)
///
/// # Errors
///
/// As [`open_passphrase`].
pub fn open_device(
    envelope: &[u8],
    device: &dyn Decapsulator,
    expected: &UvkPublic,
) -> Result<UserVaultKey, Code> {
    let rest = body(envelope, DEVICE)?;
    let (enc, sealed) = rest
        .split_at_checked(PUBLIC_KEY_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    let enc: PublicKeyBytes = enc.try_into().map_err(|_| Code::SecretDecryptFailed)?;
    let secret = hpke::open(device, &enc, &aad("device", expected)?, &[], sealed)?;
    expect(&secret, expected)
}

/// Seals a user vault key under the recovery key.
///
/// # Errors
///
/// As [`Random::fill`].
pub fn seal_recovery(
    uvk: &UserVaultKey,
    recovery: &RecoveryKey,
    random: &mut dyn Random,
) -> Result<Vec<u8>, Code> {
    let nonce: [u8; NONCE_LEN] = array(random)?;
    let key = hkdf(recovery.bytes(), b"bma-vault/v1/recovery")?;
    let sealed = aead::seal(
        &key[..],
        &nonce,
        &aad("recovery", &uvk.public())?,
        &uvk.secret_bytes()[..],
    )?;
    Ok([&[FORMAT_V1, RECOVERY][..], &nonce, &sealed].concat())
}

/// Opens a recovery envelope.
///
/// # Errors
///
/// As [`open_passphrase`].
pub fn open_recovery(
    envelope: &[u8],
    recovery: &RecoveryKey,
    expected: &UvkPublic,
) -> Result<UserVaultKey, Code> {
    let rest = body(envelope, RECOVERY)?;
    let (nonce, sealed) = rest
        .split_at_checked(NONCE_LEN)
        .ok_or(Code::SecretDecryptFailed)?;
    let key = hkdf(recovery.bytes(), b"bma-vault/v1/recovery")?;
    let secret = aead::open(&key[..], nonce, &aad("recovery", expected)?, sealed)?;
    expect(&secret, expected)
}
