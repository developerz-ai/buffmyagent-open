//! Messages sealed to this helper: HPKE base mode (`bma_vault::hpke`) to the enrolment's vault key,
//! with `info` the RFC 8785 text of `{ ctx, helper, org }`. A message sealed for another helper,
//! another org or another purpose does not open.
//!
//! | `ctx` | Holds | Opened by |
//! |---|---|---|
//! | [`RUN_TOKEN_CTX`] | the agent token of one run (`107/14`'s `run.start`) | [`open_run_token`] |
//!
//! The run token stays in daemon memory ([`RunToken`], zeroized, never printed). The daemon hands
//! it only to the shim session of that run ([`crate::runs::RunTokens`]); it never enters a child's
//! environment or arguments.
//!
//! Wire form of a sealed message: `{ "enc": <65 bytes, base64url>, "ct": <base64url> }`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_canon::{Json, canonicalize_to_bytes};
use bma_types::Code;
use bma_vault::Random;
use bma_vault::hpke::{self, Decapsulator, PublicKeyBytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The `ctx` of a run's agent token.
pub const RUN_TOKEN_CTX: &str = "bma-helper/v1/run-token";

/// The longest run token accepted.
const MAX_TOKEN: usize = 4096;

/// A sealed message as it arrives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    /// The HPKE encapsulated key, base64url.
    pub enc: String,
    /// The ciphertext with its tag, base64url.
    pub ct: String,
}

/// Who a message is for, and why.
#[derive(Clone, Copy, Debug)]
pub struct For<'a> {
    /// The purpose, such as [`RUN_TOKEN_CTX`].
    pub ctx: &'a str,
    /// The org UUID.
    pub org: &'a str,
    /// The helper id.
    pub helper: &'a str,
}

/// The HPKE `info` of `to`: the JCS of `{ ctx, helper, org }`.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` when a field has no canonical form.
pub fn info(to: For<'_>) -> Result<Vec<u8>, Code> {
    let text = |value: &str| Json::String(value.to_owned());
    let value = Json::Object(vec![
        ("ctx".to_owned(), text(to.ctx)),
        ("org".to_owned(), text(to.org)),
        ("helper".to_owned(), text(to.helper)),
    ]);
    canonicalize_to_bytes(&value, "info").map_err(|_| Code::SecretDecryptFailed)
}

/// Seals `plaintext` to the vault key `recipient` for `to`. The app's side does the same; the
/// daemon uses it in `self-test` and tests.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for a recipient that is not a P-256 point.
pub fn seal(
    recipient: &PublicKeyBytes,
    to: For<'_>,
    plaintext: &[u8],
    random: &mut dyn Random,
) -> Result<Sealed, Code> {
    let (enc, ct) = hpke::seal(recipient, &info(to)?, &[], plaintext, random)?;
    Ok(Sealed {
        enc: URL_SAFE_NO_PAD.encode(enc),
        ct: URL_SAFE_NO_PAD.encode(ct),
    })
}

/// Opens `sealed` with `vault` for `to`.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` for any other recipient, `ctx`, org or helper, or a changed byte.
pub fn open(
    vault: &dyn Decapsulator,
    to: For<'_>,
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, Code> {
    let decode = |text: &str| {
        URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| Code::SecretDecryptFailed)
    };
    let enc: PublicKeyBytes = decode(&sealed.enc)?
        .as_slice()
        .try_into()
        .map_err(|_| Code::SecretDecryptFailed)?;
    hpke::open(vault, &enc, &info(to)?, &[], &decode(&sealed.ct)?)
}

/// A run's agent token, in daemon memory only. No `Display`; `Debug` prints a placeholder.
pub struct RunToken(Zeroizing<String>);

impl std::fmt::Debug for RunToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunToken(<redacted>)")
    }
}

impl RunToken {
    /// The bearer the run's shim session forwards with.
    #[must_use]
    pub fn bearer(&self) -> bma_shim::Token {
        bma_shim::Token::new(self.0.as_str().to_owned())
    }
}

/// Opens the run token sealed to this helper for `org` and `helper`.
///
/// # Errors
///
/// `X_SECRET_DECRYPT_FAILED` when it does not open for this helper, or is not a token (printable
/// ASCII, 1 to 4096 bytes).
pub fn open_run_token(
    vault: &dyn Decapsulator,
    org: &str,
    helper: &str,
    sealed: &Sealed,
) -> Result<RunToken, Code> {
    let to = For {
        ctx: RUN_TOKEN_CTX,
        org,
        helper,
    };
    let bytes = open(vault, to, sealed)?;
    let printable =
        (1..=MAX_TOKEN).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_graphic);
    if !printable {
        return Err(Code::SecretDecryptFailed);
    }
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| Code::SecretDecryptFailed)?;
    Ok(RunToken(Zeroizing::new(text)))
}
