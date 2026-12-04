//! What a sealed form adds to `seal` (plan 104 slice 27, point 11, and slice 25, step 18): the
//! entry's binding to its setup request and link, and the carry of one more sealed field.

use bma_types::Code;
use bma_types::OrgId;
use bma_vault::managed::names::{consumed_object, segment};
use bma_vault::managed::{EntryLink, ManagedAddress, ManagedPlain, carry};

use crate::ManagedVault;

/// `requests/<org>/<link>`: created once per setup link an entry was sealed for. Its content is
/// a consumed entry's, `<entered_at>.<dk id>`, and the sweep deletes it by the same rule.
pub(crate) const REQUESTS_PREFIX: &str = "requests";

impl ManagedVault {
    /// The single-use markers of an entry: its link's, then its nonce's.
    ///
    /// `X_SECRET_BINDING_MISMATCH` when the plaintext names another setup request than the
    /// entry's `info` (a single value names none, and so does an entry without a link);
    /// `X_SECRET_VALUE_INVALID` for an id that is not one segment.
    pub(crate) fn entry_markers(
        &self,
        org: OrgId,
        link: Option<&EntryLink>,
        entry: &ManagedPlain,
    ) -> Result<Vec<String>, Code> {
        let stated = link.and_then(|from| from.request.as_deref());
        if entry.request() != stated {
            return Err(Code::SecretBindingMismatch);
        }
        let mut markers = Vec::with_capacity(2);
        if let Some(from) = link {
            markers.push(format!("{REQUESTS_PREFIX}/{org}/{}", segment(&from.link)?));
        }
        markers.push(consumed_object(org, &entry.entry_nonce)?);
        Ok(markers)
    }

    /// Step 18: the plaintext of `address.version`, the active version before it with the
    /// fields of `entry` added.
    ///
    /// `X_SECRET_VERSION_CONFLICT` for version 1; `X_SECRET_REVOKED` when `envelope` is not the
    /// active version before `address.version`; and as [`carry`].
    pub(crate) fn carried(
        &self,
        address: &ManagedAddress,
        envelope: &[u8],
        entry: ManagedPlain,
    ) -> Result<ManagedPlain, Code> {
        let before = address
            .version
            .checked_sub(1)
            .filter(|version| *version >= 1)
            .ok_or(Code::SecretVersionConflict)?;
        let previous = ManagedAddress {
            version: before,
            ..*address
        };
        // The pointer is read on this call: only the active envelope is carried forward.
        let old = self.open_plain(&previous, envelope, true)?;
        carry(old, entry)
    }
}
