//! Where an inject plan reads sealed bytes: rendering templates, the `basic` pair, the TOTP
//! seed, and the needles. The one file of `inject_plan` that calls [`SecretBytes::expose`].

#![allow(clippy::disallowed_methods)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::Code;
use zeroize::Zeroizing;

use super::fields::{FieldValue, Fields};
use super::template::{Piece, Template};
use crate::redact::Needles;
use crate::secret::SecretBytes;
use crate::totp::{self, Params};
use crate::warning::Warning;

/// A line of a multi-line secret at least this long is a needle of its own.
pub const MIN_LINE_NEEDLE: usize = 16;

/// The most bytes one rule may render: the largest sealed value and room for the text around it.
pub(crate) const MAX_RULE_BYTES: usize = 72 * 1024;
/// The most bytes all rules of a plan may render together.
pub(crate) const MAX_PLAN_BYTES: usize = 144 * 1024;
/// The most bytes a plan's response is scrubbed for: the sealed fields, their lines and what the
/// rules rendered from them, each different text counted once. The matcher holds about 40
/// encodings of every one of them, some 70 MiB at this size.
pub(crate) const MAX_SCRUB_BYTES: usize = 160 * 1024;

/// The values a template may read: fields, and the TOTP variables of this call.
pub(crate) struct Vars<'a> {
    pub fields: &'a Fields,
    pub totp: &'a [(String, Zeroizing<String>)],
}

/// A rendered template, and whether a sealed field or a TOTP code went into it.
pub(crate) struct Rendered {
    pub bytes: Zeroizing<Vec<u8>>,
    pub secret: bool,
}

impl Vars<'_> {
    /// True when `name` is something a template can read.
    pub fn knows(&self, name: &str) -> bool {
        self.fields.get(name).is_some() || self.totp.iter().any(|(n, _)| n == name)
    }
}

/// Renders `template` into at most `room` bytes. An unknown name is
/// [`Code::SecretFormatUnsupported`] (the build checks names first, so this does not happen
/// through [`super::InjectPlan::build`]), and so is a text over `room`: a template of 1,024
/// bytes can name one field 200 times, so the size is known before anything is allocated.
pub(crate) fn render(template: &Template, vars: &Vars<'_>, room: usize) -> Result<Rendered, Code> {
    let mut secret = false;
    let mut size = 0usize;
    let mut texts: Vec<&[u8]> = Vec::with_capacity(template.pieces().len());
    for piece in template.pieces() {
        let text = match piece {
            Piece::Literal(text) => text.as_bytes(),
            Piece::Var(name) => {
                let code = vars.totp.iter().find(|(n, _)| n == name);
                let (text, sealed) = match (code, vars.fields.get(name)) {
                    (Some((_, code)), _) => (code.as_bytes(), true),
                    (None, Some(FieldValue::Sealed(value))) => (value.expose(), true),
                    (None, Some(FieldValue::Agent(value))) => (value.as_bytes(), false),
                    (None, None) => return Err(Code::SecretFormatUnsupported),
                };
                secret |= sealed;
                text
            }
        };
        size += text.len();
        texts.push(text);
    }
    if size > room {
        return Err(Code::SecretFormatUnsupported);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    for text in texts {
        bytes.extend_from_slice(text);
    }
    Ok(Rendered { bytes, secret })
}

/// The previous, current and next codes of a sealed base32 seed.
pub(crate) fn totp_codes(
    seed: &SecretBytes,
    now_unix: u64,
    params: Params,
) -> Result<[Zeroizing<String>; 3], Code> {
    let key = totp::decode_seed(seed.expose())?;
    totp::codes_around(&key, now_unix, params)
}

/// `username:password` and `Basic base64(username:password)`. A `:` in the user name is
/// [`Code::SecretFormatUnsupported`].
pub(crate) fn basic(
    username: &FieldValue<'_>,
    password: &SecretBytes,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<String>), Code> {
    let user: &[u8] = match username {
        FieldValue::Sealed(value) => value.expose(),
        FieldValue::Agent(value) => value.as_bytes(),
    };
    if user.contains(&b':') {
        return Err(Code::SecretFormatUnsupported);
    }
    let mut pair = Zeroizing::new(Vec::with_capacity(user.len() + 1 + password.len()));
    pair.extend_from_slice(user);
    pair.push(b':');
    pair.extend_from_slice(password.expose());
    let mut header = Zeroizing::new(String::from("Basic "));
    STANDARD.encode_string(&*pair, &mut header);
    Ok((pair, header))
}

/// The needles of a call: every sealed field whole (a value under the redactor's minimum is
/// refused, as at seal time), each line of [`MIN_LINE_NEEDLE`] bytes or more of a multi-line
/// one, and `extra` (rendered values, the `basic` pair, TOTP codes).
pub(crate) fn needles(
    fields: &Fields,
    extra: &[Zeroizing<Vec<u8>>],
) -> Result<(Needles, Vec<Warning>), Code> {
    let (sealed, forms) = forms(fields, extra);
    let forms: Vec<&[u8]> = forms.iter().map(|form| form.as_slice()).collect();
    Needles::build(&sealed, &forms)
}

/// The bytes of the different texts among the sealed fields and `extra`, lines included: what
/// the matcher's cost grows with.
pub(crate) fn scrub_bytes(fields: &Fields, extra: &[Zeroizing<Vec<u8>>]) -> usize {
    let (sealed, forms) = forms(fields, extra);
    let mut texts: Vec<&[u8]> = sealed.iter().map(|secret| secret.expose()).collect();
    texts.extend(forms.iter().map(|form| form.as_slice()));
    texts.sort_unstable();
    texts.dedup();
    texts.iter().map(|text| text.len()).sum()
}

/// The sealed fields, and the other forms a call's needles hold: `extra`, and each line of
/// [`MIN_LINE_NEEDLE`] bytes or more of a multi-line field.
pub(crate) fn forms<'f>(
    fields: &'f Fields,
    extra: &[Zeroizing<Vec<u8>>],
) -> (Vec<&'f SecretBytes>, Vec<Zeroizing<Vec<u8>>>) {
    let sealed: Vec<&SecretBytes> = fields.sealed_values().map(|(_, value)| value).collect();
    let mut forms: Vec<Zeroizing<Vec<u8>>> = extra.to_vec();
    for value in &sealed {
        let bytes = value.expose();
        if bytes.contains(&b'\n') {
            forms.extend(
                bytes
                    .split(|b| *b == b'\n')
                    .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
                    .filter(|line| line.len() >= MIN_LINE_NEEDLE)
                    .map(|line| Zeroizing::new(line.to_vec())),
            );
        }
    }
    (sealed, forms)
}

/// What `sign` makes of the keys of `login`, which it is lent in buffers that wipe themselves.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a key id or a session token that is not text.
pub(crate) fn with_sigv4_keys<T>(
    login: &super::Sigv4Login<'_>,
    sign: impl FnOnce(&crate::sigv4::Keys<'_>) -> T,
) -> Result<T, Code> {
    let bytes = |value: &FieldValue<'_>| -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match value {
            FieldValue::Sealed(value) => value.expose().to_vec(),
            FieldValue::Agent(value) => value.as_bytes().to_vec(),
        })
    };
    let text = |bytes: &[u8]| -> Result<Zeroizing<String>, Code> {
        std::str::from_utf8(bytes)
            .map(|text| Zeroizing::new(text.to_owned()))
            .map_err(|_| Code::SecretFormatUnsupported)
    };
    let access_key_id = text(&bytes(&login.access_key_id))?;
    let session_token = login
        .session_token
        .as_ref()
        .map(|token| text(&bytes(token)))
        .transpose()?;
    Ok(sign(&crate::sigv4::Keys {
        access_key_id: &access_key_id,
        secret_access_key: login.secret_access_key.expose(),
        session_token: session_token.as_deref().map(String::as_str),
    }))
}

/// The SigV4 headers of `request`, signed with the plan's key fields.
pub(crate) fn sigv4_sign(
    login: &super::Sigv4Login<'_>,
    request: &crate::sigv4::Request<'_>,
) -> Result<Vec<(String, String)>, Code> {
    with_sigv4_keys(login, |keys| crate::sigv4::sign(request, keys))?
}
