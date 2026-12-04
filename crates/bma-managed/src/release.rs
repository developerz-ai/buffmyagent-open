//! Release to a browser extension (104/25 step 17, `POST /v1/vault/release`). Off unless the
//! person switched it on for that secret at entry, which sealed the SHA-256 of each extension
//! device key into the envelope's authenticated data. Then the value is wrapped again, with
//! HPKE, to one listed device key, for one call id, once.
//!
//! ```text
//! 0x02 (format) ‖ 0x01 (suite) ‖ HPKE enc (65) ‖ HPKE ciphertext and tag of the value
//! ```
//!
//! HPKE base mode, the suite of version 1, empty AAD, `info` the JCS of
//! `{"call_id":…,"ctx":"bma-managed/v1/release","org":…,"secret":…,"version":…}`. A device key
//! is named by the SHA-256 of its 65 uncompressed SEC1 bytes, in lowercase hex.

use bma_canon::{Json, canonicalize_to_bytes};
use bma_types::Code;
use bma_vault::format::{SUITE_V1, sha256_hex};
use bma_vault::hpke::{self, check_public_key};
use bma_vault::managed::names::segment;
use bma_vault::managed::plain::NO_RELEASE_TAGS;
use bma_vault::managed::{FORMAT_MANAGED, ManagedAddress, ManagedContent};

use crate::ManagedVault;
use crate::names::OnceKind;

/// The context of a release's HPKE `info`.
pub const RELEASE_CTX: &str = "bma-managed/v1/release";

/// `POST /v1/vault/release`.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseRequest<'a> {
    /// The org, secret and version.
    pub address: ManagedAddress,
    /// The active envelope.
    pub envelope: &'a [u8],
    /// The extension's device key: P-256, 65 uncompressed SEC1 bytes.
    pub device_public_key: &'a [u8],
    /// The one call this release is for: one object-name segment.
    pub call_id: &'a str,
}

/// The HPKE `info` of a release: what the extension must rebuild to open it.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a call id that is not one segment.
pub fn release_info(address: &ManagedAddress, call_id: &str) -> Result<Vec<u8>, Code> {
    let text = |value: String| Json::String(value);
    // A version is at most 2^53 - 1 (checked by every envelope), so the double holds it exactly.
    #[allow(clippy::cast_precision_loss)]
    let version = Json::Number(address.version as f64);
    let tree = Json::Object(vec![
        ("call_id".to_owned(), text(segment(call_id)?.to_owned())),
        ("ctx".to_owned(), text(RELEASE_CTX.to_owned())),
        ("org".to_owned(), text(address.org.to_string())),
        ("secret".to_owned(), text(address.secret.to_string())),
        ("version".to_owned(), version),
    ]);
    canonicalize_to_bytes(&tree, "release").map_err(|_| Code::SecretValueInvalid)
}

/// Whether a value sealed with `tags`, the extension keys `listed` and signed gates (`gated`)
/// may be wrapped to the device key `device_sha256`. A guarded tag beside the switch, and the
/// switch beside signed gates, are refused when an envelope is sealed and again when one is
/// opened (`bma_vault::managed::plain`); this is the third check, where the value would leave.
/// A value under signed gates never leaves: a release would be a way around the gate.
fn may_release(tags: &[String], listed: &[String], gated: bool, device_sha256: &str) -> bool {
    let guarded = tags
        .iter()
        .any(|tag| NO_RELEASE_TAGS.contains(&tag.as_str()));
    !guarded && !gated && listed.iter().any(|key| key == device_sha256)
}

impl ManagedVault {
    /// Wraps the active value to a listed extension key. The only way a value leaves the sidecar,
    /// and it leaves as HPKE ciphertext only that device opens.
    ///
    /// # Errors
    ///
    /// `X_SECRET_NOT_GRANTED` for a secret without the switch, a key that is not listed, a
    /// secret with signed gates, or one tagged `prod`, `production`, `payments` or `deploy`; `X_SECRET_REVOKED` when the envelope is not
    /// the active version; `X_SECRET_VALUE_INVALID` for a key off the curve or a call id that is
    /// not a segment; `X_BROKER_REQUEST_REPLAYED` for a call id released before.
    pub fn release(&self, request: &ReleaseRequest<'_>) -> Result<Vec<u8>, Code> {
        crate::names::not_custody(request.address.secret)?;
        let device = check_public_key(request.device_public_key)?;
        let info = release_info(&request.address, request.call_id)?;
        let plain = self.open_plain(&request.address, request.envelope, true)?;
        let gated = plain.signed_gates.is_some();
        let listed = &plain.extension_keys_sha256;
        if !may_release(&plain.tags, listed, gated, &sha256_hex(&device)) {
            return Err(Code::SecretNotGranted);
        }
        // The release format carries one value: a sealed form is never released.
        let ManagedContent::Value(value) = &plain.content else {
            return Err(Code::SecretNotGranted);
        };
        let now = self.now();
        self.consume_once(
            request.address.org,
            OnceKind::Release,
            request.call_id,
            now.saturating_add(self.limits.once_max_ttl_secs),
        )?;
        let (enc, sealed) =
            self.random(|random| hpke::seal(&device, &info, &[], value.expose(), random))?;
        Ok([&[FORMAT_MANAGED, SUITE_V1][..], &enc, &sealed].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review round 3 (B5): no envelope with a guarded tag beside the switch can be sealed or
    /// opened, so no route test reaches this check. It is held here, on its own.
    #[test]
    fn a_guarded_tag_signed_gates_or_an_unlisted_key_release_nothing() {
        let (device, other) = ("a".repeat(64), "b".repeat(64));
        let listed = [device.clone()];
        let tags =
            |list: &[&str]| -> Vec<String> { list.iter().map(|t| (*t).to_owned()).collect() };
        assert!(may_release(
            &tags(&["billing-api"]),
            &listed,
            false,
            &device
        ));
        for tag in NO_RELEASE_TAGS {
            assert!(
                !may_release(&tags(&["billing-api", tag]), &listed, false, &device),
                "{tag}"
            );
        }
        assert!(!may_release(&tags(&[]), &listed, true, &device));
        assert!(!may_release(&tags(&[]), &listed, false, &other));
        assert!(!may_release(&tags(&[]), &[], false, &device));
    }
}
