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

/// Renders `template`. An unknown name is [`Code::SecretFormatUnsupported`] (the build checks
/// names first, so this does not happen through [`super::InjectPlan::build`]).
pub(crate) fn render(template: &Template, vars: &Vars<'_>) -> Result<Rendered, Code> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut secret = false;
    for piece in template.pieces() {
        match piece {
            Piece::Literal(text) => bytes.extend_from_slice(text.as_bytes()),
            Piece::Var(name) => {
                if let Some((_, code)) = vars.totp.iter().find(|(n, _)| n == name) {
                    bytes.extend_from_slice(code.as_bytes());
                    secret = true;
                    continue;
                }
                match vars.fields.get(name) {
                    Some(FieldValue::Sealed(value)) => {
                        bytes.extend_from_slice(value.expose());
                        secret = true;
                    }
                    Some(FieldValue::Agent(value)) => bytes.extend_from_slice(value.as_bytes()),
                    None => return Err(Code::SecretFormatUnsupported),
                }
            }
        }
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

/// The SigV4 headers of `request`, signed with the plan's key fields.
pub(crate) fn sigv4_sign(
    login: &super::Sigv4Login<'_>,
    request: &crate::sigv4::Request<'_>,
) -> Result<Vec<(String, String)>, Code> {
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
    crate::sigv4::sign(
        request,
        &crate::sigv4::Keys {
            access_key_id: &access_key_id,
            secret_access_key: login.secret_access_key.expose(),
            session_token: session_token.as_deref().map(String::as_str),
        },
    )
}
