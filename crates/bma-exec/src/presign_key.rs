//! The key an `s3_presign` link is signed with: one sealed `aws_sigv4` value, or the `sigv4` rule of
//! a sealed form (104/27). Both hold the region and the service, so neither is the request's.
//!
//! A link shows the id of its key to whoever holds it, and whoever wrote a form chose which field
//! that is. So of a form the id is a plain field, or a sealed one the person read as the ID of a
//! key ([`ResolvedForm::key_ids`]); any other sealed field there would be read from the link. A
//! form with another rule beside `sigv4` signs none: a link would leave out what the person sealed
//! it to send.

use bma_broker::inject_plan::{FieldValue, InjectRule, Sigv4Login};
use bma_broker::sigv4_presign::{
    PresignSpec, Presigned, admit_login, presign_login, presign_sealed,
};
use bma_broker::{InjectPlan, Injection, Refusal};
use bma_resolve::{Resolved, ResolvedForm};
use bma_types::Code;

fn unsupported(cause: &'static str) -> Refusal {
    Refusal::from(Code::SecretFormatUnsupported).with_cause(cause)
}

/// Refuses a secret no link is signed with, before its binding, the gate and the approval.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED`; `X_BROKER_REQUEST_INVALID` for a form with a session token.
pub(crate) fn admit(resolved: &Resolved) -> Result<(), Refusal> {
    let Some(form) = &resolved.form else {
        return match &resolved.inject {
            Injection::AwsSigv4 { service, .. } if service == "s3" => Ok(()),
            _ => Err(Code::SecretFormatUnsupported.into()),
        };
    };
    let [InjectRule::Sigv4 { access_key_id, .. }] = form.rules.as_slice() else {
        return Err(unsupported("a link takes a form with a sigv4 rule alone"));
    };
    let sealed = matches!(form.fields.get(access_key_id), Some(FieldValue::Sealed(_)));
    if sealed && !form.key_ids.contains(access_key_id) {
        return Err(unsupported(
            "a link shows its key id: the form must ask for it as the ID of a key",
        ));
    }
    with_login(form, admit_login)
}

/// Step 8: the link for `spec`, signed at `now` (Unix seconds).
///
/// # Errors
///
/// As [`admit`], or the refusal of the first limit `spec` breaks.
pub(crate) fn sign(
    spec: &PresignSpec<'_>,
    resolved: &Resolved,
    now: u64,
) -> Result<Presigned, Refusal> {
    match &resolved.form {
        None => presign_sealed(spec, &resolved.inject, &resolved.secret, now),
        Some(form) => with_login(form, |login| presign_login(spec, login, now)),
    }
}

/// `run` on the login the form's `sigv4` rule names.
fn with_login<T>(
    form: &ResolvedForm,
    run: impl FnOnce(&Sigv4Login<'_>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    // No one-time code signs a link: the time is not read.
    let plan = InjectPlan::build(&form.rules, &form.fields, 0)?;
    run(plan.sigv4().ok_or(Code::SecretFormatUnsupported)?)
}
