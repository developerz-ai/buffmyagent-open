//! How a custodied set is named: `bma://oauth-<40 hex>`, the first 160 bits of SHA-256 over org,
//! connection and attempt. The same attempt always names the same set.

use bma_broker::Refusal;
use bma_types::{Code, ConnectionId, OrgId};
use sha2::{Digest, Sha256};

use crate::oauth::custody::TokenKey;

/// The prefix of every custodied set's name.
const NAME_PREFIX: &str = "oauth-";

/// The `bma://` name a custodied set is filed under, when `reference` is one.
pub(crate) fn name_of(reference: &str) -> Option<String> {
    let name = reference.strip_prefix("bma://")?;
    let hex = name.strip_prefix(NAME_PREFIX)?;
    let ok = hex.len() == 40
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| name.to_owned())
}

pub(crate) fn key(org: OrgId, connection: ConnectionId, attempt: &str) -> TokenKey {
    let digest = Sha256::digest(format!("{org}\n{connection}\n{attempt}").as_bytes());
    let hex = hex::encode(digest);
    TokenKey {
        org,
        connection,
        name: format!("{NAME_PREFIX}{}", &hex[..40]),
    }
}

pub(crate) fn named(
    org: OrgId,
    connection: ConnectionId,
    secret_ref: &str,
) -> Result<TokenKey, Refusal> {
    let name = name_of(secret_ref).ok_or(Code::SecretReferenceInvalid)?;
    Ok(TokenKey {
        org,
        connection,
        name,
    })
}

pub(crate) fn check_attempt(attempt: &str) -> Result<(), Refusal> {
    let ok = (1..=128).contains(&attempt.len())
        && attempt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("attempt"))
    }
}
