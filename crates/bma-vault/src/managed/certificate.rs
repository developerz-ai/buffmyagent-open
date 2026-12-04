//! The entry key's certificate (104/25 step 12): `{ key_id, public_key, not_before, not_after }`
//! signed with Ed25519 by the offline root. A native client has the root compiled in; the
//! browser gets it in the page bundle, which is only as good as the code the app serves.
//!
//! Signed bytes: the JCS of
//! `{"ctx":"bma-managed/v1/entry-cert","key_id":…,"not_after":…,"not_before":…,"public_key":"<hex SEC1>"}`.
//! Wire form: `{"certificate":{…the same object…},"signature":"<hex, 64 bytes>"}`, with no
//! other member anywhere.

use std::fmt;

use bma_canon::Json;
use bma_types::Code;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use super::json::{canonical, hex_array, integer, members, number, object, parse, string, text};
use super::names::segment;
use crate::format::{MAX_INTEGER, hex};
use crate::hpke::{PublicKeyBytes, check_public_key};
use crate::random::{Random, array};

/// The context of the signed certificate bytes.
pub const CERT_CTX: &str = "bma-managed/v1/entry-cert";

/// An entry key's public half and validity, as the root signs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryCertificate {
    /// The entry key's id: names `entry/<key id>` and goes into every entry's `info`.
    pub key_id: String,
    /// The P-256 public key, uncompressed SEC1.
    pub public_key: PublicKeyBytes,
    /// Valid from, Unix seconds.
    pub not_before: u64,
    /// Valid until, Unix seconds, inclusive.
    pub not_after: u64,
}

impl EntryCertificate {
    fn to_json(&self) -> Result<Json, Code> {
        segment(&self.key_id)?;
        check_public_key(&self.public_key)?;
        if self.not_before >= self.not_after || self.not_after > MAX_INTEGER {
            return Err(Code::SecretValueInvalid);
        }
        Ok(object(vec![
            ("ctx", text(CERT_CTX)),
            ("key_id", text(&self.key_id)),
            ("not_after", integer(self.not_after)),
            ("not_before", integer(self.not_before)),
            ("public_key", text(&hex(&self.public_key))),
        ]))
    }

    /// The bytes the root signs.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a key id that is not a segment, a public key off the curve,
    /// or `not_before` not before `not_after`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        canonical(&self.to_json()?, Code::SecretValueInvalid)
    }

    fn from_json(json: &Json) -> Option<Self> {
        let m = members(
            json,
            &["ctx", "key_id", "not_after", "not_before", "public_key"],
        )?;
        if string(m[0])? != CERT_CTX {
            return None;
        }
        let public_key: [u8; 65] = hex_array(&string(m[4])?)?;
        let certificate = Self {
            key_id: string(m[1])?,
            public_key: check_public_key(&public_key).ok()?,
            not_after: number(m[2], MAX_INTEGER)?,
            not_before: number(m[3], MAX_INTEGER)?,
        };
        certificate.to_bytes().ok().map(|_| certificate)
    }
}

/// A verified entry key: the only key [`super::seal_entry`] seals to. Made only by
/// [`SignedCertificate::verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPublic {
    key_id: String,
    public_key: PublicKeyBytes,
}

impl EntryPublic {
    /// The key id.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The P-256 public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKeyBytes {
        &self.public_key
    }
}

/// A certificate with the root's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCertificate {
    /// What was signed.
    pub certificate: EntryCertificate,
    /// The Ed25519 signature.
    pub signature: [u8; 64],
}

impl SignedCertificate {
    /// The wire form, as JCS.
    ///
    /// # Errors
    ///
    /// As [`EntryCertificate::to_bytes`].
    pub fn to_json_text(&self) -> Result<String, Code> {
        let tree = object(vec![
            ("certificate", self.certificate.to_json()?),
            ("signature", text(&hex(&self.signature))),
        ]);
        let bytes = canonical(&tree, Code::SecretValueInvalid)?;
        String::from_utf8(bytes).map_err(|_| Code::SecretValueInvalid)
    }

    /// Reads the wire form: one object, exactly these members, each of its type.
    ///
    /// # Errors
    ///
    /// `X_SECRET_ENTRY_KEY_STALE`: a client that cannot read the certificate cannot seal.
    pub fn from_json_text(text: &str) -> Result<Self, Code> {
        let stale = Code::SecretEntryKeyStale;
        let tree = parse(text.as_bytes(), stale)?;
        let m = members(&tree, &["certificate", "signature"]).ok_or(stale)?;
        let signature = string(m[1]).and_then(|s| hex_array(&s)).ok_or(stale)?;
        Ok(Self {
            certificate: EntryCertificate::from_json(m[0]).ok_or(stale)?,
            signature,
        })
    }

    /// Checks the root's signature and the dates at `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// `X_SECRET_ENTRY_KEY_STALE` for a bad signature, another root, or `now` outside
    /// `not_before` to `not_after`.
    pub fn verify(&self, root_public: &[u8; 32], now: u64) -> Result<EntryPublic, Code> {
        let stale = Code::SecretEntryKeyStale;
        let root = VerifyingKey::from_bytes(root_public).map_err(|_| stale)?;
        let message = self.certificate.to_bytes().map_err(|_| stale)?;
        root.verify_strict(&message, &Signature::from_bytes(&self.signature))
            .map_err(|_| stale)?;
        let certificate = &self.certificate;
        (certificate.not_before..=certificate.not_after)
            .contains(&now)
            .then(|| EntryPublic {
                key_id: certificate.key_id.clone(),
                public_key: certificate.public_key,
            })
            .ok_or(stale)
    }
}

/// The offline root's signing key: held in the key ceremony, and by tests and the fake ceremony.
/// Zeroized on drop; `Debug` prints only the public key.
pub struct OfflineRoot(SigningKey);

impl OfflineRoot {
    /// The root of a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// A new root.
    ///
    /// # Errors
    ///
    /// As [`Random::fill`].
    pub fn generate(random: &mut dyn Random) -> Result<Self, Code> {
        let seed = zeroize::Zeroizing::new(array::<32>(random)?);
        Ok(Self::from_seed(&seed))
    }

    /// The public key clients pin.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs a certificate.
    ///
    /// # Errors
    ///
    /// As [`EntryCertificate::to_bytes`].
    pub fn sign(&self, certificate: EntryCertificate) -> Result<SignedCertificate, Code> {
        let signature = self.0.sign(&certificate.to_bytes()?).to_bytes();
        Ok(SignedCertificate {
            certificate,
            signature,
        })
    }
}

impl fmt::Debug for OfflineRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OfflineRoot(public {})", hex(&self.public_key()))
    }
}
