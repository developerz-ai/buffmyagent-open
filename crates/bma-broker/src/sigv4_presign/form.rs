//! A link signed with the keys a sealed form's `sigv4` rule names (104/27).

use bma_types::Code;

use super::{PresignSpec, Presigned, limits, presign};
use crate::Refusal;
use crate::inject_plan::{Sigv4Login, with_sigv4_keys};

/// The fewest characters a form's signing key may have. A link's signature lets whoever holds it try
/// keys for as long as they like, and a form can ask a person for any value under any label. The
/// S3 services' own keys are longer than this, and the passwords people choose are shorter.
const MIN_SIGNING_KEY: usize = 20;

/// Refuses a login no link can be signed with. For before the gate: what cannot sign then spends
/// no approval.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a service other than `s3`, or keys or a region that are not
/// plain text, or a signing key short enough to guess; `X_BROKER_REQUEST_INVALID` for a session token, which a link would show.
pub fn admit_login(login: &Sigv4Login<'_>) -> Result<(), Refusal> {
    if login.service != "s3" {
        return Err(Code::SecretFormatUnsupported.into());
    }
    with_sigv4_keys(login, |keys| {
        limits::keys(&login.region, keys)?;
        // Characters, not bytes: ten of two bytes each are ten to guess. Bytes that are no text are
        // no service's key.
        let characters =
            std::str::from_utf8(keys.secret_access_key).map_or(0, |key| key.chars().count());
        if characters < MIN_SIGNING_KEY {
            return Err(Refusal::from(Code::SecretFormatUnsupported)
                .with_cause("a link could be used to guess a signing key this short"));
        }
        Ok(())
    })?
}

/// [`presign`] with the keys of `login`. The region is the sealed rule's; `spec.region` is not
/// read.
///
/// # Errors
///
/// [`admit_login`]'s, or [`presign`]'s.
pub fn presign_login(
    spec: &PresignSpec<'_>,
    login: &Sigv4Login<'_>,
    now_unix: u64,
) -> Result<Presigned, Refusal> {
    admit_login(login)?;
    let region = &login.region;
    with_sigv4_keys(login, |keys| {
        presign(&PresignSpec { region, ..*spec }, keys, now_unix)
    })?
}
