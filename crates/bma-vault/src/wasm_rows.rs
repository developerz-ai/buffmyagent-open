//! Recipient rows as the page passes them: a JSON array of
//! `{"kind":"user"|"helper","public_key":hex,"signing_key":hex (user only),"added_at":n,
//! "signer":hex,"signature":hex}`. The rows come from the cloud; whether they may be used is
//! decided by [`crate::attest::select_recipients`] inside WebAssembly.

use bma_canon::{Json, parse_json_text};
use bma_types::Code;

use crate::attest::{Recipient, RecipientKind};
use crate::format::{MAX_INTEGER, PUBLIC_KEY_LEN};

/// Lowercase hex only: one spelling per byte string.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let lower_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if !text.len().is_multiple_of(2) || !text.bytes().all(lower_hex) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

fn field<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn key(members: &[(String, Json)], name: &str) -> Option<[u8; PUBLIC_KEY_LEN]> {
    match field(members, name) {
        Some(Json::String(text)) => unhex(text)?.try_into().ok(),
        _ => None,
    }
}

fn row(json: &Json) -> Option<Recipient> {
    let Json::Object(members) = json else {
        return None;
    };
    let known = [
        "kind",
        "public_key",
        "signing_key",
        "added_at",
        "signer",
        "signature",
    ];
    if !members
        .iter()
        .all(|(name, _)| known.contains(&name.as_str()))
    {
        return None;
    }
    let kind = match field(members, "kind") {
        Some(Json::String(text)) if text == "user" => RecipientKind::User,
        Some(Json::String(text)) if text == "helper" => RecipientKind::Helper,
        _ => return None,
    };
    let added_at = match field(members, "added_at") {
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        Some(Json::Number(n)) if n.fract() == 0.0 && *n >= 0.0 && *n <= MAX_INTEGER as f64 => {
            *n as u64
        }
        _ => return None,
    };
    let signature = match field(members, "signature") {
        Some(Json::String(text)) => unhex(text)?,
        _ => return None,
    };
    let signing_key = match field(members, "signing_key") {
        None => None,
        Some(_) => Some(key(members, "signing_key")?),
    };
    Some(Recipient {
        kind,
        public_key: key(members, "public_key")?,
        signing_key,
        added_at,
        signer: key(members, "signer")?,
        signature,
    })
}

/// The rows of the JSON text.
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID` for text that is not an array of rows.
pub(crate) fn parse_rows(text: &str) -> Result<Vec<Recipient>, Code> {
    match parse_json_text(text, "recipients").map_err(|_| Code::SecretValueInvalid)? {
        Json::Array(items) => items
            .iter()
            .map(row)
            .collect::<Option<_>>()
            .ok_or(Code::SecretValueInvalid),
        _ => Err(Code::SecretValueInvalid),
    }
}
