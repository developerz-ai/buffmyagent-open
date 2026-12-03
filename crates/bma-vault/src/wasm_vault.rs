//! The unlocked vault in the browser build: [`VaultHandle`]. See `wasm.rs`.
//!
//! The handle wraps item keys only to recipient rows whose attestation chain ends in a signer it
//! trusts: its own signing key, and the keys the page pinned locally with
//! [`VaultHandle::trust_signer`] (never keys read from the cloud). Every other row is skipped and
//! reported back.

use bma_types::Code;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::attest::{RecipientKind, Skipped, TrustedSigners, attest, select_recipients};
use crate::envelope::{self, KdfCost};
use crate::hpke::PublicKeyBytes;
use crate::item::ItemAddress;
use crate::keys::{ItemKey, UserVaultKey};
use crate::plain::{Content, ItemBinding, ItemPlain, SecretValue};
use crate::random::OsRandom;
use crate::wasm::{PrecomputedDh, address, device_envelope_enc, key, refuse, uvk_public};
use crate::wasm_rows::parse_rows;
use crate::wasm_written::{Written, empty};
use crate::{item, plain_read, version_sig, wrap};

/// An unlocked user vault key, held inside WebAssembly memory.
#[wasm_bindgen]
pub struct VaultHandle {
    uvk: UserVaultKey,
    trusted: TrustedSigners,
}

impl VaultHandle {
    pub(crate) fn from_uvk(uvk: UserVaultKey) -> Self {
        let mut trusted = TrustedSigners::new();
        trusted.trust(uvk.public().signing);
        Self { uvk, trusted }
    }

    /// Wraps `key` to the rows the handle may trust, skipping and reporting the rest.
    fn wrap_rows(
        &self,
        at: &ItemAddress,
        key: &ItemKey,
        rows_json: &str,
        into: &mut Written,
    ) -> Result<(), JsError> {
        let rows = parse_rows(rows_json).map_err(refuse)?;
        let (chosen, skipped) = select_recipients(at.org, at.item, &rows, &self.trusted);
        for (index, row) in rows.iter().enumerate() {
            if chosen.iter().any(|picked| std::ptr::eq(*picked, row)) {
                into.wraps.push(
                    wrap::wrap_item_key(at, key, &row.public_key, &mut OsRandom).map_err(refuse)?,
                );
                into.accepted
                    .push(u32::try_from(index).map_err(|_| refuse(Code::SecretValueInvalid))?);
            }
        }
        for (index, reason) in skipped {
            into.skipped
                .push(u32::try_from(index).map_err(|_| refuse(Code::SecretValueInvalid))?);
            into.reasons.push(String::from(match reason {
                Skipped::Unattested => "unattested",
                Skipped::UnknownSigner => "unknown_signer",
                Skipped::BadSignature => "bad_signature",
                Skipped::Revoked => "revoked",
            }));
        }
        Ok(())
    }
}

#[wasm_bindgen]
impl VaultHandle {
    /// Unlocks with the passphrase. The public halves may come from the cloud: a passphrase
    /// envelope cannot be made without the passphrase.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` for a wrong passphrase, `X_SECRET_FORMAT_UNSUPPORTED`.
    pub fn unlock_passphrase(
        envelope: &[u8],
        passphrase: String,
        hpke: &[u8],
        signing: &[u8],
    ) -> Result<VaultHandle, JsError> {
        let passphrase = Zeroizing::new(passphrase);
        let uvk = envelope::open_passphrase(envelope, &passphrase, &uvk_public(hpke, signing)?)
            .map_err(refuse)?;
        Ok(Self::from_uvk(uvk))
    }

    /// Unlocks with this browser's device key: `shared` is `deriveBits(deviceKey, enc)`.
    /// `pinned_hpke` and `pinned_signing` are the vault key's public halves as this device stored
    /// them when it was enrolled, never what the cloud serves now (`envelope::open_device`).
    ///
    /// # Errors
    ///
    /// As [`VaultHandle::unlock_passphrase`].
    pub fn unlock_device(
        envelope: &[u8],
        shared: Vec<u8>,
        device_public: &[u8],
        pinned_hpke: &[u8],
        pinned_signing: &[u8],
    ) -> Result<VaultHandle, JsError> {
        let shared = Zeroizing::new(shared);
        let peer = key(&device_envelope_enc(envelope)?)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        if shared.len() != 32 {
            return Err(refuse(Code::SecretDecryptFailed));
        }
        secret.copy_from_slice(&shared);
        let dh = PrecomputedDh {
            public: key(device_public)?,
            peer,
            shared: secret,
        };
        let expected = uvk_public(pinned_hpke, pinned_signing)?;
        let uvk = envelope::open_device(envelope, &dh, &expected).map_err(refuse)?;
        Ok(Self::from_uvk(uvk))
    }

    /// Revokes a key the page recorded as revoked (a helper, a user, an old signing key): it is
    /// never wrapped to or trusted again by this handle.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` when it is not a P-256 point.
    pub fn revoke(&mut self, key_bytes: &[u8]) -> Result<(), JsError> {
        self.trusted.revoke(key(key_bytes)?);
        Ok(())
    }

    /// Trusts a signing key the page pinned locally (one this user attested earlier).
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` when it is not a P-256 point.
    pub fn trust_signer(&mut self, pinned: &[u8]) -> Result<(), JsError> {
        self.trusted.trust(key(pinned)?);
        Ok(())
    }

    /// The HPKE public key items are wrapped to.
    #[must_use]
    pub fn hpke_public(&self) -> Vec<u8> {
        self.uvk.public().hpke.to_vec()
    }

    /// The signing public key.
    #[must_use]
    pub fn signing_public(&self) -> Vec<u8> {
        self.uvk.public().signing.to_vec()
    }

    /// A new passphrase envelope ("change passphrase").
    ///
    /// # Errors
    ///
    /// `X_SECRET_PASSPHRASE_WEAK`, `X_SECRET_SOURCE_UNAVAILABLE`.
    pub fn passphrase_envelope(&self, passphrase: String) -> Result<Vec<u8>, JsError> {
        let passphrase = Zeroizing::new(passphrase);
        envelope::seal_passphrase(&self.uvk, &passphrase, KdfCost::DEFAULT, &mut OsRandom)
            .map_err(refuse)
    }

    /// A device envelope for another device ("add device").
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID`, `X_SECRET_SOURCE_UNAVAILABLE`.
    pub fn device_envelope(&self, device_public: &[u8]) -> Result<Vec<u8>, JsError> {
        envelope::seal_device(&self.uvk, &key(device_public)?, &mut OsRandom).map_err(refuse)
    }

    /// Attests a recipient for an item: the DER signature to store with its row. A user passes
    /// its signing key in `signing_key`; a helper passes an empty array. Pin the attested user's
    /// signing key locally if it should sign in turn.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a key, kind or id outside its rule.
    pub fn attest(
        &self,
        org: &str,
        item: &str,
        kind: &str,
        recipient: &[u8],
        signing_key: &[u8],
        added_at: u64,
    ) -> Result<Vec<u8>, JsError> {
        let kind = match kind {
            "user" => RecipientKind::User,
            "helper" => RecipientKind::Helper,
            _ => return Err(refuse(Code::SecretValueInvalid)),
        };
        let signing: Option<PublicKeyBytes> = if signing_key.is_empty() {
            None
        } else {
            Some(key(signing_key)?)
        };
        let at = address(org, item, 1)?;
        attest(
            &self.uvk,
            at.org,
            at.item,
            kind,
            &key(recipient)?,
            signing.as_ref(),
            added_at,
        )
        .map(|row| row.signature)
        .map_err(refuse)
    }

    /// Re-wraps an item key from this vault's wrap to the attested rows of `rows_json` ("share
    /// to a helper", "rotate the vault key"). The item key never leaves WebAssembly memory.
    ///
    /// # Errors
    ///
    /// `X_SECRET_DECRYPT_FAILED` when the wrap is not this vault's, `X_SECRET_VALUE_INVALID`.
    pub fn rewrap(
        &self,
        org: &str,
        item: &str,
        version: u64,
        wrap: &[u8],
        rows_json: &str,
    ) -> Result<Written, JsError> {
        let at = address(org, item, version)?;
        let item_key = wrap::unwrap_item_key(&at, wrap, self.uvk.decapsulator()).map_err(refuse)?;
        let mut written = empty();
        self.wrap_rows(&at, &item_key, rows_json, &mut written)?;
        Ok(written)
    }

    /// Writes an item version holding `value`, signed by this vault, wrapped to this vault
    /// ([`Written::own_wrap`]) and to the attested rows of `rows_json`. `inject` is the JSON of
    /// the injection, `{"type":"bearer"}`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a field outside its rule, `X_SECRET_SOURCE_UNAVAILABLE`.
    #[allow(clippy::too_many_arguments)]
    pub fn write_value(
        &self,
        org: &str,
        item: &str,
        version: u64,
        value: Vec<u8>,
        hosts: Vec<String>,
        ports: Vec<u16>,
        allow_private: bool,
        database: Option<String>,
        inject: &str,
        tags: Vec<String>,
        created_by: &str,
        created_at: u64,
        rows_json: &str,
    ) -> Result<Written, JsError> {
        let plain = ItemPlain {
            content: Content::Value(SecretValue::new(Zeroizing::new(value)).map_err(refuse)?),
            binding: ItemBinding {
                hosts,
                ports,
                allow_private,
                database,
            },
            inject: plain_read::inject_from_text(inject).map_err(refuse)?,
            tags,
            created_by: created_by.to_owned(),
            created_at,
        };
        let at = address(org, item, version)?;
        let item_key = ItemKey::generate(&mut OsRandom).map_err(refuse)?;
        let ciphertext = item::seal_item(&at, &plain, &item_key, &mut OsRandom).map_err(refuse)?;
        let mut written = empty();
        written.signature =
            version_sig::sign_version(&self.uvk, &at, &ciphertext).map_err(refuse)?;
        written.signer = self.uvk.public().signing.to_vec();
        written.own_wrap =
            wrap::wrap_item_key(&at, &item_key, &self.uvk.public().hpke, &mut OsRandom)
                .map_err(refuse)?;
        written.ciphertext = ciphertext;
        self.wrap_rows(&at, &item_key, rows_json, &mut written)?;
        Ok(written)
    }
}
