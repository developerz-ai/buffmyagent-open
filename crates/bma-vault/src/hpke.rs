//! HPKE, RFC 9180, base mode, single shot: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
//!
//! The key schedule is written out here rather than taken from a crate so that the private half
//! of a recipient key never has to be in this process: [`Decapsulator`] answers the one
//! Diffie-Hellman the receiver needs. The browser keeps its device key in WebCrypto and answers
//! it with `deriveBits`. RFC 9180 test vector A.3 proves the schedule (unit tests below and
//! `tests/vectors.rs`).

use bma_types::Code;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::aead;
use crate::format::{NONCE_LEN, PUBLIC_KEY_LEN};
use crate::random::Random;

const KEM_ID: [u8; 2] = [0x00, 0x10];
const KDF_ID: [u8; 2] = [0x00, 0x01];
const AEAD_AES_256_GCM: [u8; 2] = [0x00, 0x02];
const KEY_LEN: usize = 32;

/// A P-256 public key, uncompressed SEC1: `0x04 || x || y`.
pub type PublicKeyBytes = [u8; PUBLIC_KEY_LEN];

/// The receiver's half of a decapsulation: its public key, and the one Diffie-Hellman with the
/// sender's ephemeral key. Native keys implement it with [`KeyPair`]; the browser binding
/// implements it with a WebCrypto callback, so its private key never enters this crate.
pub trait Decapsulator {
    /// The receiver's public key.
    fn public_key(&self) -> &PublicKeyBytes;
    /// The x coordinate of `secret * peer`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when `peer` is not a point on the curve or the operation fails.
    fn diffie_hellman(&self, peer: &PublicKeyBytes) -> Result<Zeroizing<[u8; 32]>, Code>;
}

/// A P-256 key pair held in this process. The secret is zeroized on drop.
pub struct KeyPair {
    secret: SecretKey,
    public: PublicKeyBytes,
}

impl KeyPair {
    /// RFC 9180 `DeriveKeyPair` for DHKEM(P-256): the same 32 input bytes give the same pair.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` in the 2^-32 case where 256 candidates all miss the curve order.
    pub fn derive(ikm: &[u8]) -> Result<Self, Code> {
        let prk = labeled_extract(&kem_suite(), &[], b"dkp_prk", ikm);
        for counter in 0..=u8::MAX {
            let mut candidate = Zeroizing::new([0u8; 32]);
            labeled_expand(
                &kem_suite(),
                &prk,
                b"candidate",
                &[counter],
                &mut candidate[..],
            )?;
            if let Ok(secret) = SecretKey::from_slice(&candidate[..]) {
                return Ok(Self::from_secret(secret));
            }
        }
        Err(Code::SecretValueInvalid)
    }

    /// A new pair from 32 random bytes.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`] and [`KeyPair::derive`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        let mut ikm = Zeroizing::new([0u8; 32]);
        random.fill(&mut ikm[..])?;
        Self::derive(&ikm[..])
    }

    /// The pair of a 32-byte secret scalar.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the bytes are zero or not below the curve order.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, Code> {
        SecretKey::from_slice(bytes)
            .map(Self::from_secret)
            .map_err(|_| Code::SecretDecryptFailed)
    }

    fn from_secret(secret: SecretKey) -> Self {
        let public = encode_public(&secret.public_key());
        Self { secret, public }
    }

    /// The secret scalar, for an envelope only. Zeroized when dropped.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&self.secret.to_bytes());
        out
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KeyPair(public {})",
            crate::format::sha256_hex(&self.public)
        )
    }
}

impl Decapsulator for KeyPair {
    fn public_key(&self) -> &PublicKeyBytes {
        &self.public
    }

    fn diffie_hellman(&self, peer: &PublicKeyBytes) -> Result<Zeroizing<[u8; 32]>, Code> {
        let peer = PublicKey::from_sec1_bytes(peer).map_err(|_| Code::SecretDecryptFailed)?;
        let shared = self.secret.diffie_hellman(&peer);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

/// Checks that bytes are an uncompressed point on P-256.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when they are not.
pub fn check_public_key(bytes: &[u8]) -> Result<PublicKeyBytes, Code> {
    let key = PublicKey::from_sec1_bytes(bytes).map_err(|_| Code::SecretValueInvalid)?;
    let encoded = encode_public(&key);
    (encoded[..] == *bytes)
        .then_some(encoded)
        .ok_or(Code::SecretValueInvalid)
}

fn encode_public(key: &PublicKey) -> PublicKeyBytes {
    let point = key.as_affine().to_sec1_point(false);
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

/// Seals `plaintext` to `recipient`, drawing the ephemeral key from `random`. Answers `enc` and
/// the ciphertext with its tag.
///
/// # Errors
///
/// As [`seal_with_ephemeral`].
pub fn seal(
    recipient: &PublicKeyBytes,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    random: &mut dyn Random,
) -> Result<(PublicKeyBytes, Vec<u8>), Code> {
    let ephemeral = KeyPair::generate(random)?;
    seal_with_ephemeral(recipient, info, aad, plaintext, &ephemeral)
}

/// [`seal`] with a given ephemeral key pair: for known-answer vectors only. An ephemeral key is
/// used once.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` when `recipient` is not a point on the curve.
pub fn seal_with_ephemeral(
    recipient: &PublicKeyBytes,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ephemeral: &KeyPair,
) -> Result<(PublicKeyBytes, Vec<u8>), Code> {
    check_public_key(recipient)?;
    let dh = ephemeral
        .diffie_hellman(recipient)
        .map_err(|_| Code::SecretValueInvalid)?;
    let enc = ephemeral.public;
    let shared = shared_secret(&dh, &enc, recipient)?;
    let (key, nonce) = key_schedule(&shared, info, AEAD_AES_256_GCM)?;
    Ok((enc, aead::seal(&key, &nonce, aad, plaintext)?))
}

/// Opens what [`seal`] made for the receiver behind `receiver`.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` for a wrong key, a changed `info`, `aad`, `enc` or ciphertext.
pub fn open(
    receiver: &dyn Decapsulator,
    enc: &PublicKeyBytes,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let dh = receiver.diffie_hellman(enc)?;
    let shared = shared_secret(&dh, enc, receiver.public_key())?;
    let (key, nonce) = key_schedule(&shared, info, AEAD_AES_256_GCM)?;
    aead::open(&key, &nonce, aad, sealed)
}

fn kem_suite() -> Vec<u8> {
    [b"KEM".as_slice(), &KEM_ID].concat()
}

fn hpke_suite(aead_id: [u8; 2]) -> Vec<u8> {
    [b"HPKE".as_slice(), &KEM_ID, &KDF_ID, &aead_id].concat()
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let input = Zeroizing::new([b"HPKE-v1".as_slice(), suite, label, ikm].concat());
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &input);
    Zeroizing::new(prk.to_vec())
}

fn labeled_expand(
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Code> {
    let length = u16::try_from(out.len()).map_err(|_| Code::SecretValueInvalid)?;
    let labeled = [
        &length.to_be_bytes(),
        b"HPKE-v1".as_slice(),
        suite,
        label,
        info,
    ]
    .concat();
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| Code::SecretValueInvalid)?
        .expand(&labeled, out)
        .map_err(|_| Code::SecretValueInvalid)
}

/// DHKEM `ExtractAndExpand`, with `kem_context = enc || pkR`.
fn shared_secret(
    dh: &[u8; 32],
    enc: &PublicKeyBytes,
    recipient: &PublicKeyBytes,
) -> Result<Zeroizing<[u8; 32]>, Code> {
    let prk = labeled_extract(&kem_suite(), &[], b"eae_prk", dh);
    let context = [enc.as_slice(), recipient.as_slice()].concat();
    let mut out = Zeroizing::new([0u8; 32]);
    labeled_expand(&kem_suite(), &prk, b"shared_secret", &context, &mut out[..])?;
    Ok(out)
}

/// Base mode key schedule: the AEAD key and base nonce. Sequence 0 only, so the nonce is used
/// as is. The key length follows the AEAD: 16 for AES-128-GCM (vector A.3), 32 here.
fn key_schedule(
    shared: &[u8; 32],
    info: &[u8],
    aead_id: [u8; 2],
) -> Result<(Zeroizing<Vec<u8>>, [u8; NONCE_LEN]), Code> {
    let suite = hpke_suite(aead_id);
    let psk_id_hash = labeled_extract(&suite, &[], b"psk_id_hash", &[]);
    let info_hash = labeled_extract(&suite, &[], b"info_hash", info);
    let context = [&[0x00u8][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(&suite, shared, b"secret", &[]);
    let key_len = if aead_id == AEAD_AES_256_GCM {
        KEY_LEN
    } else {
        16
    };
    let mut key = Zeroizing::new(vec![0u8; key_len]);
    labeled_expand(&suite, &secret, b"key", &context, &mut key)?;
    let mut nonce = [0u8; NONCE_LEN];
    labeled_expand(&suite, &secret, b"base_nonce", &context, &mut nonce)?;
    Ok((key, nonce))
}

#[cfg(test)]
#[path = "hpke_a3.rs"]
mod a3;
