//! When the redactor's matcher is built. Building it costs time in proportion to the secret:
//! about 2 ms for a 2 KiB token and tens of milliseconds for a 64 KiB value, with memory of
//! under 1 MiB and about 26 MiB.
//!
//! - A caller that sends one credential many times (an access token on every request) builds
//!   [`PreparedScrub`] once and hands it to [`Broker::fetch_prepared`](crate::Broker::fetch_prepared).
//! - Any other call builds per call: inline for a secret up to [`INLINE_BUILD_MAX`] bytes, on
//!   the blocking pool past it, so an async worker thread never spends tens of milliseconds on
//!   one tenant's large value.

use bma_types::Code;
use subtle::ConstantTimeEq;

use crate::call::Credential;
use crate::call_needles::{Login, forms_for, needles_for};
use crate::error::Refusal;
use crate::inject_plan::InjectPlan;
use crate::proxy::ProxyHop;
use crate::redact::{Needles, copies_of};
use crate::secret::SecretBytes;
use crate::warning::Warning;

/// The most secret bytes whose matcher is built on the calling thread.
pub const INLINE_BUILD_MAX: usize = 4096;

/// The needles of one credential, built once. A clone shares the matcher.
#[derive(Clone)]
pub struct PreparedScrub {
    needles: Needles,
    warnings: Vec<Warning>,
    /// Which credential these are the needles of (`identity`).
    identity: [u8; 32],
}

impl PreparedScrub {
    /// Builds the needles of `credential`. Blocking work in proportion to the secret: call it
    /// where the credential is made, off the async worker threads.
    ///
    /// # Errors
    ///
    /// As a call with this credential: a value too short to scrub, or one its injection refuses.
    pub fn new(credential: Credential<'_>) -> Result<Self, Refusal> {
        let identity = identity(credential)?;
        let (needles, warnings) = needles_for(Some(credential), None, None)?;
        Ok(Self {
            needles,
            warnings,
            identity,
        })
    }

    /// The needles, when they are this call's: built for the same secret under an injection
    /// that derives the same forms, compared in constant time. Needles prepared for another
    /// credential are never used; the call builds its own.
    pub(crate) fn for_call(
        &self,
        credential: Option<Credential<'_>>,
    ) -> Option<(Needles, Vec<Warning>)> {
        let theirs = identity(credential?).ok()?;
        bool::from(self.identity.ct_eq(&theirs))
            .then(|| (self.needles.clone(), self.warnings.clone()))
    }
}

/// The needles of one call, built where the size of its secrets says: see the module header.
pub(crate) async fn needles_of_call(
    (credential, plan): (Option<Credential<'_>>, Option<&InjectPlan<'_>>),
    proxy: Option<&ProxyHop<'_>>,
    prepared: Option<&PreparedScrub>,
) -> Result<(Needles, Vec<Warning>), Refusal> {
    // Prepared needles cover one credential: never a sealed form's plan.
    let prepared = prepared.filter(|_| plan.is_none());
    if let Some(ready) = prepared.and_then(|scrub| scrub.for_call(credential)) {
        return Ok(ready);
    }
    let (secrets, derived) = forms_for(credential, plan, login_of(proxy))?;
    let size: usize = secrets.iter().map(|secret| secret.len()).sum();
    if size <= INLINE_BUILD_MAX {
        return needles_for(credential, plan, login_of(proxy));
    }
    // Copies in buffers that wipe themselves: the blocking task cannot borrow the call.
    let owned = copies_of(&secrets);
    let built = tokio::task::spawn_blocking(move || {
        let secrets: Vec<&SecretBytes> = owned.iter().collect();
        let extra: Vec<&[u8]> = derived.iter().map(|form| form.as_slice()).collect();
        Needles::build(&secrets, &extra)
    });
    Ok(built
        .await
        .map_err(|_| Refusal::from(Code::SecretFormatUnsupported))??)
}

/// Which credential a set of needles belongs to: SHA-256 over the exact secret and every form
/// its injection derives from it (the `basic` pair, the AWS keys), each with its length before
/// it. Two credentials have the same needles exactly when they have the same identity. A
/// digest, so no copy of the value is kept.
fn identity(credential: Credential<'_>) -> Result<[u8; 32], Code> {
    use sha2::Digest;
    let derived = credential.injection.derived_forms(credential.secret)?;
    let mut hash = sha2::Sha256::new();
    let mut part = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    part(credential.secret.expose());
    derived.iter().for_each(|form| part(form));
    Ok(hash.finalize().into())
}

/// The proxy's login, as the redactor takes it.
fn login_of<'a>(proxy: Option<&'a ProxyHop<'a>>) -> Option<Login<'a>> {
    proxy
        .and_then(ProxyHop::login)
        .map(|login| (login.secret, login.pair()))
}
