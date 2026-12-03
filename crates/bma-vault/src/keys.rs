//! The keys of the hierarchy: item keys, the user vault key and the recovery key. None of them
//! implements `Debug`, `Display`, `Clone` or `Serialize`, and each is zeroized when dropped.

use std::fmt;

use bma_types::Code;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::Zeroizing;

use crate::format::{PUBLIC_KEY_LEN, sha256_hex};
use crate::hpke::{Decapsulator, KeyPair, PublicKeyBytes};
use crate::random::{Random, array};

/// The length of the private halves of a user vault key: two P-256 scalars.
pub(crate) const UVK_SECRET_LEN: usize = 64;

/// An item key: 32 random bytes, new for every item version, stored only as wraps.
pub struct ItemKey(Zeroizing<[u8; 32]>);

impl ItemKey {
    /// A new item key.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        array(random).map(|bytes| Self(Zeroizing::new(bytes)))
    }

    /// An item key from its 32 bytes: an unwrapped key, or a known-answer vector.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when `bytes` is not 32 bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let array: [u8; 32] = bytes.try_into().map_err(|_| Code::SecretDecryptFailed)?;
        Ok(Self(Zeroizing::new(array)))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The public halves of a user vault key: what the cloud stores and what others wrap and attest
/// to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvkPublic {
    /// The HPKE key items are wrapped to.
    pub hpke: PublicKeyBytes,
    /// The ECDSA key that signs recipient attestations.
    pub signing: PublicKeyBytes,
}

impl UvkPublic {
    /// SHA-256 of the HPKE public key, lowercase hex: the key's name in every context.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.hpke)
    }
}

/// A user vault key: an HPKE pair and a signing pair. Made on a client at vault setup, its
/// private halves leave that client only inside an envelope.
pub struct UserVaultKey {
    hpke: KeyPair,
    signing: SigningKey,
}

impl UserVaultKey {
    /// A new user vault key.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        let hpke = KeyPair::generate(random)?;
        let signing = KeyPair::generate(random)?;
        Self::from_halves(hpke, &signing.secret_bytes()[..])
    }

    fn from_halves(hpke: KeyPair, signing: &[u8]) -> Result<Self, Code> {
        let signing = SigningKey::from_slice(signing).map_err(|_| Code::SecretDecryptFailed)?;
        Ok(Self { hpke, signing })
    }

    /// The private halves, for sealing into an envelope.
    pub(crate) fn secret_bytes(&self) -> Zeroizing<[u8; UVK_SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; UVK_SECRET_LEN]);
        out[..32].copy_from_slice(&self.hpke.secret_bytes()[..]);
        out[32..].copy_from_slice(&self.signing.to_bytes());
        out
    }

    /// The key whose private halves an envelope held.
    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self, Code> {
        if bytes.len() != UVK_SECRET_LEN {
            return Err(Code::SecretDecryptFailed);
        }
        let hpke = KeyPair::from_secret_bytes(&bytes[..32])?;
        Self::from_halves(hpke, &bytes[32..])
    }

    /// The public halves.
    #[must_use]
    pub fn public(&self) -> UvkPublic {
        UvkPublic {
            hpke: *self.hpke.public_key(),
            signing: encode_verifying(self.signing.verifying_key()),
        }
    }

    /// The HPKE half, to open the wraps addressed to this key.
    #[must_use]
    pub fn decapsulator(&self) -> &dyn Decapsulator {
        &self.hpke
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }
}

pub(crate) fn encode_verifying(key: &VerifyingKey) -> PublicKeyBytes {
    let point = key.as_affine().to_sec1_point(false);
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// 32 bytes are 256 bits: 52 base32 characters, the last one carrying 1 bit.
const RECOVERY_CHARS: usize = 52;

/// The recovery key: 32 random bytes, shown once as 52 base32 characters in groups of 4.
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

impl RecoveryKey {
    /// A new recovery key.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        array(random).map(|bytes| Self(Zeroizing::new(bytes)))
    }

    /// The text shown to the person once: `ABCD-EFGH-…`, 13 groups of 4.
    #[must_use]
    pub fn to_display(&self) -> Zeroizing<String> {
        let mut chars = Zeroizing::new(String::with_capacity(RECOVERY_CHARS + 12));
        let mut buffer: u16 = 0;
        let mut bits = 0u32;
        let mut written = 0usize;
        let mut push = |index: u16, out: &mut String| {
            if written > 0 && written.is_multiple_of(4) {
                out.push('-');
            }
            out.push(char::from(BASE32[usize::from(index & 31)]));
            written += 1;
        };
        for byte in self.0.iter() {
            buffer = (buffer << 8) | u16::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                push(buffer >> bits, &mut chars);
            }
        }
        // 256 = 51 * 5 + 1: one bit is left, padded with four zero bits.
        push(buffer << (5 - bits), &mut chars);
        chars
    }

    /// Reads the text back. Case, hyphens and spaces are ignored.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` for a text that is not 52 base32 characters of 32 bytes.
    pub fn parse(text: &str) -> Result<Self, Code> {
        let mut out = Zeroizing::new([0u8; 32]);
        let mut buffer: u32 = 0;
        let mut bits = 0u32;
        let mut count = 0usize;
        let mut filled = 0usize;
        for byte in text.bytes().filter(|byte| !matches!(byte, b'-' | b' ')) {
            let upper = byte.to_ascii_uppercase();
            let value = BASE32
                .iter()
                .position(|digit| *digit == upper)
                .ok_or(Code::SecretDecryptFailed)?;
            count += 1;
            buffer = (buffer << 5) | u32::try_from(value).map_err(|_| Code::SecretDecryptFailed)?;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                let slot = out.get_mut(filled).ok_or(Code::SecretDecryptFailed)?;
                *slot =
                    u8::try_from((buffer >> bits) & 0xff).map_err(|_| Code::SecretDecryptFailed)?;
                filled += 1;
            }
            buffer &= (1 << bits) - 1;
        }
        // The 4 padding bits of the last character are zero: one key has one spelling.
        if count != RECOVERY_CHARS || filled != 32 || buffer != 0 {
            return Err(Code::SecretDecryptFailed);
        }
        Ok(Self(out))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Placeholders only: a key never prints.
macro_rules! redacted_debug {
    ($($name:ident),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    )+};
}

redacted_debug!(ItemKey, UserVaultKey, RecoveryKey);
