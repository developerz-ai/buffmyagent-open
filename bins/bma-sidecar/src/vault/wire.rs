//! The bodies of the vault routes. Strict: every object refuses a field it does not know. Binary
//! fields are base64url without padding, ids are lowercase hyphenated UUIDs, a data key id is 32
//! hex characters and a digest 64, as the key store names them.

use bma_exec::check::is_uuid;
use bma_exec::schema::b64;
use bma_managed::{ActivePointer, Sealed};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::managed::{DkId, ManagedAddress, PointerState};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use super::wire_form::segment;
pub use super::wire_form::{Carry, DisplayBody, GateSignatureBody};

/// A version: a whole number from 1, as the contract's `minimum: 1` says. `0` is a body that
/// does not parse (HTTP 400), not a refusal of the vault.
fn version<'de, D: Deserializer<'de>>(from: D) -> Result<u64, D::Error> {
    match u64::deserialize(from)? {
        0 => Err(D::Error::custom("a version is at least 1")),
        version => Ok(version),
    }
}

/// `expected`: required, and null or a version. A field with its own reader has no default, so
/// a body without it does not parse.
fn expected<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u64>, D::Error> {
    match Option::<u64>::deserialize(from)? {
        Some(0) => Err(D::Error::custom("a version is at least 1")),
        expected => Ok(expected),
    }
}

/// `secrets` of a destroy: null or at most [`DESTROY_MAX`](super::destroy::DESTROY_MAX) ids, as
/// the contract's `maxItems` says. A longer list is a body that does not parse (HTTP 400).
fn secrets<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<ItemId>>, D::Error> {
    match Option::<Vec<ItemId>>::deserialize(from)? {
        Some(list) if list.len() > super::destroy::DESTROY_MAX => {
            Err(D::Error::custom("at most 1000 secrets"))
        }
        list => Ok(list),
    }
}

/// A call id: `[A-Za-z0-9_-]{1,128}`, the contract's pattern. Anything else is a body that does
/// not parse (HTTP 400).
fn call_id<'de, D: Deserializer<'de>>(from: D) -> Result<String, D::Error> {
    let id = String::deserialize(from)?;
    let ok = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    if (1..=128).contains(&id.len()) && id.bytes().all(ok) {
        Ok(id)
    } else {
        Err(D::Error::custom("a call id is 1 to 128 of A-Z a-z 0-9 _ -"))
    }
}

/// `entered_by`: null or a person's id. Anything else is a body that does not parse (HTTP 400).
fn person<'de, D: Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(from)? {
        Some(id) if !is_uuid(&id) => Err(D::Error::custom("a person is a lowercase UUID")),
        person => Ok(person),
    }
}

/// Which version of which secret.
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    /// The org.
    pub org: OrgId,
    /// The secret.
    pub secret: ItemId,
    /// The version, from 1.
    #[serde(deserialize_with = "version")]
    pub version: u64,
}

impl From<Address> for ManagedAddress {
    fn from(address: Address) -> Self {
        Self {
            org: address.org,
            secret: address.secret,
            version: address.version,
        }
    }
}

/// `POST /v1/vault/seal`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealBody {
    /// The org, secret and version the entry was sealed for.
    #[serde(flatten)]
    pub address: Address,
    /// The entry key the browser sealed to.
    pub key_id: String,
    /// The entry ciphertext.
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
    /// The person whose session posts the entry, or null: then its person is not compared.
    #[serde(default, deserialize_with = "person")]
    pub entered_by: Option<String>,
    /// The setup request the entry answers, or null (slice 27): bound by the entry.
    #[serde(default, deserialize_with = "segment")]
    pub request: Option<String>,
    /// The single-use id of the setup link the entry came from, or null: one entry per link.
    #[serde(default, deserialize_with = "segment")]
    pub link: Option<String>,
    /// Step 18: the entry holds only one more sealed field, added to the active envelope of the
    /// version before.
    #[serde(default)]
    pub carry: Option<Carry>,
}

/// `POST /v1/vault/abandon`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonBody {
    /// The org, secret and version the candidate is of.
    #[serde(flatten)]
    pub address: Address,
    /// The candidate data key, 32 hex characters.
    pub dk_id: String,
}

/// `POST /v1/vault/activate`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateBody {
    /// The org, secret and version to make active.
    #[serde(flatten)]
    pub address: Address,
    /// The candidate data key, 32 hex characters.
    pub dk_id: String,
    /// The envelope stored as pending.
    #[serde(with = "b64")]
    pub envelope: Vec<u8>,
    /// The active version it replaces; null for a first activation. Required.
    #[serde(deserialize_with = "expected")]
    pub expected: Option<u64>,
}

/// `POST /v1/vault/destroy`: a list of secrets, or the whole org.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestroyBody {
    /// The org.
    pub org: OrgId,
    /// The secrets to destroy, at most 1000.
    #[serde(default, deserialize_with = "secrets")]
    pub secrets: Option<Vec<ItemId>>,
    /// True: every secret of the org, then the org's key.
    #[serde(default)]
    pub org_deleted: bool,
    /// With `org_deleted`: the `next` of the answer before, to go on where that call stopped.
    #[serde(default)]
    pub after: Option<String>,
}

/// `POST /v1/vault/rotate-org`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgBody {
    /// The org.
    pub org: OrgId,
}

/// `POST /v1/vault/sweep`: one org. Every org is the timer's sweep, under its lease.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SweepBody {
    /// The org. Required.
    pub org: OrgId,
}

/// `POST /v1/vault/regate`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegateBody {
    /// The org, the secret and its current version.
    #[serde(flatten)]
    pub address: Address,
    /// The active envelope.
    #[serde(with = "b64")]
    pub envelope: Vec<u8>,
    /// The gate change statement's canonical bytes.
    #[serde(with = "b64")]
    pub statement: Vec<u8>,
    /// Required when the secret has signed gates now.
    #[serde(default)]
    pub signature: Option<GateSignatureBody>,
}

/// `POST /v1/vault/release`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBody {
    /// The org, secret and version.
    #[serde(flatten)]
    pub address: Address,
    /// The active envelope.
    #[serde(with = "b64")]
    pub envelope: Vec<u8>,
    /// The extension's device key: P-256, 65 uncompressed SEC1 bytes.
    #[serde(with = "b64")]
    pub device_public_key: Vec<u8>,
    /// The one call the release is for.
    #[serde(deserialize_with = "call_id")]
    pub call_id: String,
}

/// A sealed candidate: what the app stores, then activates.
#[derive(Serialize)]
pub struct SealedAnswer {
    /// The version the candidate is of.
    pub version: u64,
    /// The envelope. Ciphertext.
    #[serde(with = "b64")]
    pub envelope: Vec<u8>,
    /// The candidate data key.
    pub dk_id: String,
    /// SHA-256 of the envelope's authenticated data.
    pub aad_sha256: String,
    /// The display envelope of a sealed form, for `POST /v1/vault/display`; null for a single
    /// value. Ciphertext.
    pub display_sealed: Option<super::wire_form::Binary>,
}

impl SealedAnswer {
    /// `sealed`, as a candidate of `version`.
    #[must_use]
    pub fn of(version: u64, sealed: Sealed) -> Self {
        Self {
            version,
            dk_id: sealed.dk_id.to_hex(),
            aad_sha256: sealed
                .aad_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            envelope: sealed.envelope,
            display_sealed: sealed.display.map(super::wire_form::Binary),
        }
    }
}

/// The pointer of a secret: ids and digests, never a key.
#[derive(Serialize)]
pub struct PointerAnswer {
    /// The version it names.
    pub version: u64,
    /// Its data key id.
    pub dk_id: String,
    /// SHA-256 of its envelope's authenticated data.
    pub aad_sha256: String,
    /// `active` or `destroyed`.
    pub state: &'static str,
}

impl From<ActivePointer> for PointerAnswer {
    fn from(pointer: ActivePointer) -> Self {
        Self {
            version: pointer.version,
            dk_id: pointer.dk_id,
            aad_sha256: pointer.aad_sha256,
            state: match pointer.state {
                PointerState::Active => "active",
                PointerState::Destroyed => "destroyed",
            },
        }
    }
}

/// A data key id from its 32 hex characters.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID`.
pub fn dk_id(text: &str) -> Result<DkId, Code> {
    DkId::from_hex(text).map_err(|_| Code::BrokerRequestInvalid)
}

/// A released value: HPKE ciphertext only the listed device opens.
#[derive(Serialize)]
pub struct Ciphertext {
    /// The ciphertext.
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
}
