//! The pin store: the approver keys this helper trusts, set at pairing and changed only by a
//! pinned signature or local access (contracts "Trust roots"). The cloud can relay a key, never
//! add one: a key it names that is not here counts as nothing.
//!
//! Record fields follow `108/08` ("Pin record"). `revoked_at` is a tombstone kept forever, so an
//! old add statement cannot re-add a key; `suspended` is what an unsigned cloud revoke sets, since
//! removing an approver can only deny.

use bma_types::Code;
use serde::{Deserialize, Serialize};

use crate::encoding::b64u_decode;
use crate::reason::Refusal;
use crate::sig::{is_p256_spki, key_id};

/// A key's tier. A rule names the lowest tier that may release it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// Everyday approvals.
    Low,
    /// Money, high-risk rules, gate changes, approver changes.
    High,
}

/// One public key of a pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinKey {
    /// The tier this key releases.
    pub tier: Tier,
    /// SPKI DER, base64url without padding, P-256 only.
    pub spki: String,
}

impl PinKey {
    /// Its key id ([`key_id`]), `None` when `spki` is not base64url.
    #[must_use]
    pub fn id(&self) -> Option<String> {
        b64u_decode(&self.spki).map(|spki| key_id(&spki))
    }
}

/// One approver device (or the enrolment passkey).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// The device id (a passkey uses its credential id).
    pub device: String,
    /// The person. Quorum counts distinct `user`, never distinct device.
    pub user: String,
    /// What the person called it.
    pub name: String,
    /// Keys by tier. A key in two tiers is refused.
    pub keys: Vec<PinKey>,
    /// The key-agreement key a sealed request is encrypted to, X9.63 base64url.
    #[serde(default)]
    pub hpke: Option<String>,
    /// `pair` for the enrolment passkey and phones paired by QR, else the device id that signed
    /// the add.
    pub added_by: String,
    /// Unix seconds of the revoke. Kept forever.
    #[serde(default)]
    pub revoked_at: Option<u64>,
    /// Set by an unsigned cloud revoke. Only a signature or the local command clears it.
    #[serde(default)]
    pub suspended: bool,
    /// Statement nonces this pin's statements used, kept past `exp`.
    #[serde(default)]
    pub last_nonces: Vec<String>,
}

impl Pin {
    /// Neither revoked nor suspended.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.revoked_at.is_none() && !self.suspended
    }
}

/// `pins.json`: the pins plus where passkey evidence may come from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// Every pin, tombstones included.
    pub pins: Vec<Pin>,
    /// App origins a passkey assertion may name.
    pub origins: Vec<String>,
    /// The relying party id of passkey assertions.
    pub rp_id: String,
}

/// A pinned key found by its id.
#[derive(Clone, Debug)]
pub struct Found<'a> {
    /// The pin that holds it.
    pub pin: &'a Pin,
    /// Its tier.
    pub tier: Tier,
    /// SPKI DER.
    pub spki: Vec<u8>,
}

impl Pins {
    /// `true` when at least one pin can approve.
    #[must_use]
    pub fn has_active(&self) -> bool {
        self.pins.iter().any(Pin::is_active)
    }

    /// The active key whose SPKI hashes to `key` (see [`key_id`]). Revoked and suspended pins
    /// hold no keys for this purpose.
    #[must_use]
    pub fn find_active(&self, key: &str) -> Option<Found<'_>> {
        self.pins
            .iter()
            .filter(|pin| pin.is_active())
            .flat_map(|pin| pin.keys.iter().map(move |pin_key| (pin, pin_key)))
            .find_map(|(pin, pin_key)| {
                let spki = b64u_decode(&pin_key.spki)?;
                (key_id(&spki) == key).then_some(Found {
                    pin,
                    tier: pin_key.tier,
                    spki,
                })
            })
    }

    /// Pins the enrolment passkey (slice 04): tier `high`, `added_by: "pair"`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEY_NOT_PINNED` when the key is not P-256 SPKI, or is already held by any pin,
    /// tombstones included.
    pub fn pin_enrolment_passkey(
        &mut self,
        device: &str,
        user: &str,
        name: &str,
        spki_b64u: &str,
    ) -> Result<(), Refusal> {
        let key = PinKey {
            tier: Tier::High,
            spki: spki_b64u.to_owned(),
        };
        self.add(Pin {
            device: device.to_owned(),
            user: user.to_owned(),
            name: name.to_owned(),
            keys: vec![key],
            hpke: None,
            added_by: "pair".to_owned(),
            revoked_at: None,
            suspended: false,
            last_nonces: Vec::new(),
        })
    }

    /// Adds a pin after its source was verified (pairing, a signed add, the local CLI).
    ///
    /// # Errors
    ///
    /// `X_HELPER_KEY_NOT_PINNED` for a key that is not P-256 SPKI, a key in two tiers, a device or
    /// key already present (a tombstone included), or a pin without keys.
    pub fn add(&mut self, pin: Pin) -> Result<(), Refusal> {
        let refuse = || Err(Refusal::code(Code::HelperKeyNotPinned));
        if pin.keys.is_empty() || self.pins.iter().any(|held| held.device == pin.device) {
            return refuse();
        }
        let mut ids = Vec::new();
        for key in &pin.keys {
            let Some(spki) = b64u_decode(&key.spki).filter(|spki| is_p256_spki(spki)) else {
                return refuse();
            };
            ids.push(key_id(&spki));
        }
        let held = self.pins.iter().flat_map(|held| &held.keys);
        let held: Vec<String> = held
            .filter_map(|key| b64u_decode(&key.spki).map(|spki| key_id(&spki)))
            .collect();
        let mut seen = ids.clone();
        seen.sort();
        seen.dedup();
        if seen.len() != ids.len() || ids.iter().any(|id| held.contains(id)) {
            return refuse();
        }
        self.pins.push(pin);
        Ok(())
    }

    /// The unsigned cloud revoke: suspends the pin. It can only deny.
    pub fn suspend(&mut self, device: &str) -> bool {
        let pin = self.pins.iter_mut().find(|pin| pin.device == device);
        pin.map(|pin| pin.suspended = true).is_some()
    }

    /// Revokes a pin for good (the local CLI, or a verified revoke statement). The record stays.
    pub fn revoke(&mut self, device: &str, now: u64) -> bool {
        let pin = self.pins.iter_mut().find(|pin| pin.device == device);
        pin.map(|pin| {
            pin.revoked_at.get_or_insert(now);
        })
        .is_some()
    }
}
