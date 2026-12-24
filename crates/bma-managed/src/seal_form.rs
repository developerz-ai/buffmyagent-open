//! What a sealed form adds to `seal` (plan 104 slice 27, point 11, and slice 25, step 18): the
//! entry's binding to its setup request and link, and the carry of one more sealed field.
//!
//! Who may carry: when the active version has signed gates, only an approver of them. A key the
//! set lists signs a [`CarryStatement`] naming the secret, the version the carry makes, the
//! raised fields and the SHA-256 of the entry, until `exp`. Without signed gates no signature is
//! needed, as for the first turn-on of gates ([`crate::regate`]). The statement needs no marker
//! of its own: it lets one entry in, and an entry seals once.

use bma_types::Code;
use bma_types::OrgId;
use bma_vault::format::sha256_hex;
use bma_vault::managed::names::{consumed_object, segment};
use bma_vault::managed::{
    CarryStatement, DkId, EntryLink, ManagedAddress, ManagedContent, ManagedPlain, SignedGates,
    carry,
};

use crate::ManagedVault;
use crate::limits::Limits;
use crate::regate::{GateSignature, signed_by};
use crate::seal::SealRequest;

/// `requests/<org>/<link>`: created once per setup link, by the first entry that is sealed for
/// it, and the sweep deletes it by a consumed entry's rule.
pub(crate) const REQUESTS_PREFIX: &str = "requests";

/// Step 18: the version an entry adds its fields to.
#[derive(Clone, Copy, Debug)]
pub struct CarryOnto<'a> {
    /// The active envelope of the version before.
    pub envelope: &'a [u8],
    /// The canonical bytes of the [`CarryStatement`]. Required when the active version has
    /// signed gates, not read otherwise.
    pub statement: Option<&'a [u8]>,
    /// The signature on it.
    pub signature: Option<GateSignature<'a>>,
}

/// A single-use marker of an entry: its object name, and what the entry writes in it.
pub(crate) type Marker = (String, String);

impl ManagedVault {
    /// The single-use markers of an entry sealed as `dk_id`, in the order they are spent.
    ///
    /// | Marker | Content | A second write |
    /// |---|---|---|
    /// | The link's | `<entered_at>.<entry nonce>` | Refused from another entry. The same entry passes: a try that failed before the next marker was written is made again |
    /// | The entry nonce's | `<entered_at>.<dk id>` | Refused: the entry was sealed as another candidate |
    ///
    /// `X_SECRET_VALUE_INVALID` for an id that is not one segment.
    pub(crate) fn entry_markers(
        org: OrgId,
        link: Option<&EntryLink>,
        (entered_at, entry_nonce): (u64, &str),
        dk_id: &DkId,
    ) -> Result<Vec<Marker>, Code> {
        let mut markers = Vec::with_capacity(2);
        if let Some(from) = link {
            markers.push((
                format!("{REQUESTS_PREFIX}/{org}/{}", segment(&from.link)?),
                format!("{entered_at}.{entry_nonce}"),
            ));
        }
        markers.push((
            consumed_object(org, entry_nonce)?,
            format!("{entered_at}.{}", dk_id.to_hex()),
        ));
        Ok(markers)
    }

    /// Step 18: the plaintext of `request.address.version`, the active version before it with the
    /// fields of `entry` added.
    ///
    /// `X_SECRET_VERSION_CONFLICT` for version 1; `X_SECRET_REVOKED` when the envelope is not the
    /// active version before it; `X_HELPER_GATE_SIGNATURE` when that version has signed gates and
    /// no key of theirs signed for this entry, `X_SECRET_EXPIRED` for a signed statement past its
    /// `exp`; and as [`carry`].
    pub(crate) fn carried(
        &self,
        request: &SealRequest<'_>,
        onto: &CarryOnto<'_>,
        entry: ManagedPlain,
    ) -> Result<ManagedPlain, Code> {
        let address = &request.address;
        let before = address
            .version
            .checked_sub(1)
            .filter(|version| *version >= 1)
            .ok_or(Code::SecretVersionConflict)?;
        let previous = ManagedAddress {
            version: before,
            ..*address
        };
        // The pointer is read on this call: only the active envelope is carried forward, and
        // only its gates say who may sign.
        let old = self.open_plain(&previous, onto.envelope, true)?;
        if let Some(gates) = &old.signed_gates {
            self.agreed(gates, request, onto, &entry)?;
        }
        carry(old, entry)
    }

    /// Refuses a carry of `entry` that no key of `gates` signed for.
    fn agreed(
        &self,
        gates: &SignedGates,
        request: &SealRequest<'_>,
        onto: &CarryOnto<'_>,
        entry: &ManagedPlain,
    ) -> Result<(), Code> {
        let refused = Code::HelperGateSignature;
        let bytes = onto.statement.ok_or(refused)?;
        if !signed_by(gates, bytes, onto.signature) {
            return Err(refused);
        }
        let statement = CarryStatement::from_bytes(bytes).map_err(|_| refused)?;
        let ManagedContent::Fields(raised) = &entry.content else {
            return Err(refused);
        };
        let names_this_entry = statement.address == request.address
            && statement.fields == raised.names()
            && statement.entry_sha256 == sha256_hex(request.entry);
        let now = self.now();
        let too_far = statement.exp > now.saturating_add(self.limits.once_max_ttl_secs);
        if !names_this_entry || too_far {
            return Err(refused);
        }
        if Limits::nonce_expired(statement.exp, now) {
            return Err(Code::SecretExpired);
        }
        Ok(())
    }
}
