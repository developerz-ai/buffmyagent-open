//! The logins a plan resolves for kinds that write no request position of their own: a database
//! login and a SigV4 credential.

use bma_types::Code;

use super::fields::{FieldValue, Fields};
use super::refuse;
use crate::error::Refusal;
use crate::secret::SecretBytes;

/// A database login resolved from a `sql_login` rule. No `Debug`: it holds the password.
pub struct SqlLogin<'f> {
    /// The user name.
    pub username: FieldValue<'f>,
    /// The password: always sealed.
    pub password: &'f SecretBytes,
    /// The database name.
    pub database: FieldValue<'f>,
}

/// A SigV4 credential resolved from a `sigv4` rule. The caller builds
/// [`crate::sigv4::Keys`] from it and signs the request after [`InjectPlan::apply`]. No
/// `Debug`: it holds the key.
pub struct Sigv4Login<'f> {
    /// The access key id.
    pub access_key_id: FieldValue<'f>,
    /// The secret access key: always sealed.
    pub secret_access_key: &'f SecretBytes,
    /// The session token, if any.
    pub session_token: Option<FieldValue<'f>>,
    /// The region.
    pub region: String,
    /// The service.
    pub service: String,
}

/// The sealed field `name` that rule `at` needs.
pub(super) fn sealed<'f>(
    fields: &'f Fields,
    name: &str,
    at: usize,
) -> Result<&'f SecretBytes, Refusal> {
    fields
        .sealed(name)
        .ok_or_else(|| refuse(Code::SecretFormatUnsupported, at))
}

/// The field `name` that rule `at` reads, sealed or not.
pub(super) fn any<'f>(
    fields: &'f Fields,
    name: &str,
    at: usize,
) -> Result<FieldValue<'f>, Refusal> {
    fields
        .get(name)
        .ok_or_else(|| refuse(Code::SecretFormatUnsupported, at))
}
