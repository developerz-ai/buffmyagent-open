//! The needles of one call: every secret it carries and the forms its injection derives from
//! them. Shared by every transport: the native broker builds them where their size says
//! (`scrub.rs`), the WebAssembly core inline.

use zeroize::Zeroizing;

use crate::call::Credential;
use crate::error::Refusal;
use crate::inject_plan::InjectPlan;
use crate::redact::{Forms, Needles};
use crate::secret::SecretBytes;
use crate::warning::Warning;

/// A login besides the target's credential (the proxy's): its secret and its `user:password`
/// pair.
pub type Login<'a> = (&'a SecretBytes, Zeroizing<Vec<u8>>);

/// The target's credential (or the sealed fields of its plan) and a login, with their derived
/// forms.
pub(crate) fn forms_for<'a>(
    credential: Option<Credential<'a>>,
    plan: Option<&'a InjectPlan<'a>>,
    login: Option<Login<'a>>,
) -> Result<Forms<'a>, Refusal> {
    let mut forms = match credential {
        Some(credential) => credential.injection.forms(credential.secret)?,
        None => Forms::default(),
    };
    if let Some(plan) = plan {
        let (sealed, rendered) = plan.scrub_forms();
        forms.secrets.extend(sealed);
        forms.around.extend(rendered);
    }
    if let Some((secret, pair)) = login {
        forms.secrets.push(secret);
        forms.around.push(pair);
    }
    Ok(forms)
}

/// Every form of the target's credential, of every sealed field of its plan (104/27: each line
/// of a multi-line field, each rendered value, the one-time codes around now), and of a login
/// (the proxy's, as its secret and its `user:password` pair). Shared by every transport.
///
/// # Errors
///
/// A credential whose keys cannot be read (an `aws_sigv4` value, a `basic_pair`), or a short secret.
pub fn needles_for(
    credential: Option<Credential<'_>>,
    plan: Option<&InjectPlan<'_>>,
    login: Option<Login<'_>>,
) -> Result<(Needles, Vec<Warning>), Refusal> {
    Ok(forms_for(credential, plan, login)?.needles()?)
}
