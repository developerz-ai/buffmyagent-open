//! A sealed form's inject rules, judged when an entry is sealed (plan 104 slice 27, point 3):
//! by the broker's own reader and the broker's own plan builder, the ones that run at call time
//! (`bma_resolve::convert::check_usable`), so a rule list that seals is one a call can use and no
//! second parser decides what a template reads. The forced-secret rule itself is `bma_vault`'s
//! (`form_check`), applied to the entry here and by the page that made it.

use bma_resolve::convert;
use bma_types::Code;
use bma_vault::managed::{ManagedContent, ManagedPlain, form_check};

use crate::gate_classes::Refused;

/// The cause of a refused rule list. Fixed text: nothing of the entry is echoed.
pub const UNUSABLE_RULES: &str = "an inject rule does not fit the entry: every field a rule names must be sealed or listed in the form, a password, secret key or seed must be sealed, a database login's user and database must not be, and a header, query parameter, form field or JSON member named as a credential must read a sealed field";

/// Refuses a fields plaintext whose rules no call could use at `now`.
pub(crate) fn check_rules(plain: &ManagedPlain, now: u64) -> Result<(), Refused> {
    let ManagedContent::Fields(sealed) = &plain.content else {
        return Ok(());
    };
    convert::check_usable(sealed, now).map_err(|_| Refused {
        code: Code::SecretValueInvalid,
        cause: Some(UNUSABLE_RULES),
    })
}

/// Refuses an entry of a form that leaves a field in the open which must be sealed, or whose
/// labels do not read as they look. Asked of an entry, never of a version that is opened.
pub(crate) fn check_sealing(entry: &ManagedPlain) -> Result<(), Code> {
    match &entry.content {
        ManagedContent::Fields(fields) => form_check::check_sealing(fields),
        ManagedContent::Value(_) => Ok(()),
    }
}
