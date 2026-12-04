//! The envelope's authenticated data: the JCS of
//!
//! ```text
//! { "ctx": "bma-managed/v1/item", "extension_keys_sha256": […], "field_names": ["value"],
//!   "hosts": ["api.example.com"], "inject_sha256": "<hex>", "org": …, "ports": [443],
//!   "secret": …, "signed_gates": null | {…}, "version": 3 }
//! ```
//!
//! The envelope carries these bytes in clear, so the sidecar can read the gates and hosts before
//! it opens anything. The same facts are sealed inside the plaintext, and an envelope opens only
//! when both copies agree; the executor enforces the copy inside.

use bma_types::Code;
use sha2::{Digest, Sha256};

use super::ManagedAddress;
use super::gates::SignedGates;
use super::json::{
    canonical, hex_array, integer, is_sha256_hex, is_sorted_set, number, parse, string, strings,
    text, texts,
};
use super::plain::{self, ManagedPlain};
use crate::format::hex;

/// The context of the envelope's AAD.
pub const ITEM_CTX: &str = "bma-managed/v1/item";

/// The authenticated data of one envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeAad {
    /// The org, secret and version. The sidecar compares them with the request's.
    pub address: ManagedAddress,
    /// The binding's host patterns, as sealed.
    pub hosts: Vec<String>,
    /// The binding's ports, as sealed.
    pub ports: Vec<u16>,
    /// SHA-256 of the JCS of `inject`.
    pub inject_sha256: [u8; 32],
    /// The sealed field names, sorted.
    pub field_names: Vec<String>,
    /// The signed gates, or `None`.
    pub signed_gates: Option<SignedGates>,
    /// The extension keys the value may be released to, sorted; empty when the switch is off.
    pub extension_keys_sha256: Vec<String>,
}

impl EnvelopeAad {
    /// The AAD of a plaintext sealed at `address`.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` when a field breaks its rule.
    pub fn of(address: &ManagedAddress, plain: &ManagedPlain) -> Result<Self, Code> {
        address.check()?;
        Ok(Self {
            address: *address,
            hosts: plain.binding.hosts.clone(),
            ports: plain.binding.ports.clone(),
            inject_sha256: plain::inject_sha256(plain)?,
            field_names: plain::field_names(plain),
            signed_gates: plain.signed_gates.clone(),
            extension_keys_sha256: plain.extension_keys_sha256.clone(),
        })
    }

    /// Whether the copies inside `plain` are these.
    pub(crate) fn matches(&self, plain: &ManagedPlain) -> bool {
        plain::inject_sha256(plain).is_ok_and(|digest| digest == self.inject_sha256)
            && plain.binding.hosts == self.hosts
            && plain.binding.ports == self.ports
            && plain::field_names(plain) == self.field_names
            && plain.signed_gates == self.signed_gates
            && plain.extension_keys_sha256 == self.extension_keys_sha256
    }

    /// The JCS bytes.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` for a version outside 1 to 2^53 - 1.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        let ports = self.ports.iter().map(|port| integer(u64::from(*port)));
        let tree = self.address.members(vec![
            ("ctx", text(ITEM_CTX)),
            ("extension_keys_sha256", texts(&self.extension_keys_sha256)),
            ("field_names", texts(&self.field_names)),
            ("hosts", texts(&self.hosts)),
            ("inject_sha256", text(&hex(&self.inject_sha256))),
            ("ports", bma_canon::Json::Array(ports.collect())),
            (
                "signed_gates",
                SignedGates::to_json(self.signed_gates.as_ref()),
            ),
        ])?;
        canonical(&tree, Code::SecretValueInvalid)
    }

    /// SHA-256 of [`Self::to_bytes`]: what the pointer records.
    ///
    /// # Errors
    ///
    /// As [`Self::to_bytes`].
    pub fn sha256(&self) -> Result<[u8; 32], Code> {
        Ok(Sha256::digest(self.to_bytes()?).into())
    }

    /// Reads the bytes back, strictly: only the one spelling [`Self::to_bytes`] writes. Lists are
    /// checked for their shape here; their content is checked against the plaintext on open.
    ///
    /// # Errors
    ///
    /// `X_SECRET_FORMAT_UNSUPPORTED`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let tree = parse(bytes, refused)?;
        let extra = [
            "ctx",
            "extension_keys_sha256",
            "field_names",
            "hosts",
            "inject_sha256",
            "ports",
            "signed_gates",
        ];
        let (address, m) = ManagedAddress::from_object(&tree, &extra).ok_or(refused)?;
        if string(m[0]).as_deref() != Some(ITEM_CTX) {
            return Err(refused);
        }
        let ports = match m[5] {
            bma_canon::Json::Array(items) => items
                .iter()
                .map(|item| number(item, u64::from(u16::MAX)).and_then(|p| u16::try_from(p).ok()))
                .collect::<Option<Vec<_>>>()
                .ok_or(refused)?,
            _ => return Err(refused),
        };
        let aad = Self {
            address,
            extension_keys_sha256: strings(m[1]).ok_or(refused)?,
            field_names: strings(m[2]).ok_or(refused)?,
            hosts: strings(m[3]).ok_or(refused)?,
            inject_sha256: string(m[4])
                .and_then(|digest| hex_array(&digest))
                .ok_or(refused)?,
            ports,
            signed_gates: SignedGates::from_json(m[6]).ok_or(refused)?,
        };
        let shaped = is_sorted_set(&aad.field_names)
            && is_sorted_set(&aad.extension_keys_sha256)
            && aad
                .extension_keys_sha256
                .iter()
                .all(|key| is_sha256_hex(key));
        (shaped && aad.to_bytes().map_err(|_| refused)? == bytes)
            .then_some(aad)
            .ok_or(refused)
    }
}
