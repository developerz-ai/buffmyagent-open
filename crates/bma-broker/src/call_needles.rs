//! The needles of one call: every secret it carries and the forms its injection derives from
//! them. Shared by every transport: the native broker builds them where their size says
//! (`scrub.rs`), the WebAssembly core inline.

use zeroize::Zeroizing;

use crate::call::Credential;
use crate::error::Refusal;
use crate::inject_plan::InjectPlan;
use crate::redact::Needles;
use crate::secret::SecretBytes;
use crate::warning::Warning;

/// The secrets of a call and the forms its injections derive from them.
pub(crate) type Forms<'a> = (Vec<&'a SecretBytes>, Vec<Zeroizing<Vec<u8>>>);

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
    let (mut secrets, mut derived) = (Vec::new(), Vec::new());
    if let Some(plan) = plan {
        let (sealed, forms) = plan.scrub_forms();
        secrets.extend(sealed);
        derived.extend(forms);
    }
    if let Some(credential) = credential {
        secrets.push(credential.secret);
        derived.extend(credential.injection.derived_forms(credential.secret)?);
    }
    if let Some((secret, pair)) = login {
        secrets.push(secret);
        derived.push(pair);
    }
    Ok((secrets, derived))
}

/// Every form of the target's credential, of every sealed field of its plan (104/27: each line
/// of a multi-line field, each rendered value, the one-time codes around now), and of a login
/// (the proxy's, as its secret and its `user:password` pair). Shared by every transport.
///
/// # Errors
///
/// A credential whose derived forms cannot be read (`aws_sigv4` value), or a short secret.
pub fn needles_for(
    credential: Option<Credential<'_>>,
    plan: Option<&InjectPlan<'_>>,
    login: Option<Login<'_>>,
) -> Result<(Needles, Vec<Warning>), Refusal> {
    let (secrets, derived) = forms_for(credential, plan, login)?;
    if secrets.is_empty() {
        return Ok((Needles::none(), Vec::new()));
    }
    let extra: Vec<&[u8]> = derived.iter().map(|form| form.as_slice()).collect();
    Ok(Needles::build(&secrets, &extra)?)
}
