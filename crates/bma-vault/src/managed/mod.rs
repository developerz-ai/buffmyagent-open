//! The managed vault (slice 104/25), the default: we hold the keys, calls work at any hour with
//! no unlock, and a value is opened only inside the sidecar, for one call. Pure formats and the
//! key hierarchy; the key service is `bma-keysvc`'s and the routes are the sidecar's.
//!
//! Format byte `0x02`, the suite of version 1 (HPKE DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
//! AES-256-GCM). Known answers: `vectors/managed-vault-v1.json`.
//!
//! | Module | Holds |
//! |---|---|
//! | [`hierarchy`] | [`OrgKey`], [`DataKey`], [`DkId`], the data key wrap and the org key AAD |
//! | [`names`] | The key store's object names, each segment checked |
//! | [`pointer`] | [`Pointer`], the active version of a secret |
//! | [`plain`] | [`ManagedPlain`], sealed by the browser and by the envelope alike |
//! | [`aad`] | [`EnvelopeAad`], the authenticated data an envelope carries in clear |
//! | [`envelope`] | Seal, open and peek an envelope under its data key |
//! | [`entry`] | The entry: a [`ManagedPlain`] sealed by the person's browser to the entry key |
//! | [`certificate`] | The entry key's certificate, signed by the offline root |
//! | [`gates`] | [`SignedGates`] and the [`GateChange`] statement |
//!
//! Slice 27's multi-field plaintext, and step 18's `carry` (a pure function from the old and the
//! entry plaintext to the next one, which keeps hosts, rules and gates), extend [`ManagedContent`]
//! and [`plain::field_names`] / [`plain::inject_sha256`]; nothing else changes shape.

pub mod aad;
pub mod certificate;
pub mod entry;
pub mod envelope;
pub mod gates;
pub mod hierarchy;
pub(crate) mod json;
pub mod names;
pub mod plain;
pub mod pointer;

use std::str::FromStr;

use bma_canon::Json;
use bma_types::{Code, ItemId, OrgId};

pub use aad::EnvelopeAad;
pub use certificate::{EntryCertificate, EntryPublic, OfflineRoot, SignedCertificate};
pub use entry::{EntryInfo, entry_key_aad, open_entry, seal_entry};
pub use envelope::{EnvelopeHeader, open_envelope, peek_envelope, seal_envelope};
pub use gates::{GateChange, SignedGates};
pub use hierarchy::{
    DataKey, DkId, OrgKey, org_key_aad, rewrap_data_key, unwrap_data_key, wrap_data_key,
};
pub use plain::{ManagedContent, ManagedPlain};
pub use pointer::{Pointer, PointerState};

use crate::format::MAX_INTEGER;
use json::{integer, members, number, object, string, text};

/// The format byte of the managed vault's envelope and entry.
pub const FORMAT_MANAGED: u8 = 0x02;

/// Which version of which secret: bound into every AAD, `info` and object name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ManagedAddress {
    /// The org that owns the secret.
    pub org: OrgId,
    /// The secret.
    pub secret: ItemId,
    /// The version, from 1. Each version has its own data key.
    pub version: u64,
}

impl ManagedAddress {
    pub(crate) fn check(&self) -> Result<(), Code> {
        (1..=MAX_INTEGER)
            .contains(&self.version)
            .then_some(())
            .ok_or(Code::SecretValueInvalid)
    }

    /// The object `{org, secret, version}` with `extra` members.
    pub(crate) fn members(&self, extra: Vec<(&str, Json)>) -> Result<Json, Code> {
        self.check()?;
        let mut all = vec![
            ("org", text(&self.org.to_string())),
            ("secret", text(&self.secret.to_string())),
            ("version", integer(self.version)),
        ];
        all.extend(extra);
        Ok(object(all))
    }

    /// The address of three members read from a tree.
    pub(crate) fn from_members(org: &Json, secret: &Json, version: &Json) -> Option<Self> {
        let address = Self {
            org: OrgId::from_str(&string(org)?).ok()?,
            secret: ItemId::from_str(&string(secret)?).ok()?,
            version: number(version, MAX_INTEGER)?,
        };
        address.check().ok().map(|()| address)
    }

    /// The address of an `{org, secret, version, …}` object with exactly `extra` other members.
    pub(crate) fn from_object<'a>(json: &'a Json, extra: &[&str]) -> Option<(Self, Vec<&'a Json>)> {
        let names: Vec<&str> = ["org", "secret", "version"]
            .into_iter()
            .chain(extra.iter().copied())
            .collect();
        let m = members(json, &names)?;
        let address = Self::from_members(m[0], m[1], m[2])?;
        Some((address, m[3..].to_vec()))
    }
}
