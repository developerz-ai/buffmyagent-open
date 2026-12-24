//! What a builder takes besides the request itself: who asks, for which project, until when.

use std::collections::BTreeMap;

use crate::fault::Fault;
use crate::parts::Sha256Hex;
use crate::request::CanonicalRequest;

/// The fields of a canonical request that do not come from the prepared call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestContext {
    /// Lowercase UUID of the org row.
    pub org: String,
    /// Lowercase UUID of the project row.
    pub project: String,
    /// Lowercase UUID of the connection, or `builtin:<name>`.
    pub connection: String,
    /// `user:<uuid>` or `agent:<uuid>`.
    pub actor: String,
    /// Lowercase UUID of the run, `None` when there is none.
    pub run: Option<String>,
    /// 22 characters of base64url: 16 random bytes the caller drew.
    pub nonce: String,
    /// Unix seconds after which the approval is void.
    pub exp: u64,
    /// The plain values of the connection the call uses, by name; empty for a call that uses
    /// none. The caller of a builder says which: the builders cannot tell.
    pub fields: BTreeMap<String, String>,
}

impl RequestContext {
    /// The validated request for one prepared call.
    pub(crate) fn request(
        &self,
        method: &str,
        url: &str,
        headers: Sha256Hex,
        body: Sha256Hex,
    ) -> Result<CanonicalRequest, Fault> {
        let request = CanonicalRequest {
            v: 1,
            org: self.org.clone(),
            project: self.project.clone(),
            connection: self.connection.clone(),
            method: method.to_owned(),
            url: url.to_owned(),
            headers_sha256: headers.into_string(),
            body_sha256: body.into_string(),
            actor: self.actor.clone(),
            run: self.run.clone(),
            nonce: self.nonce.clone(),
            exp: self.exp,
            fields: self.fields.clone(),
        };
        request.validate()?;
        Ok(request)
    }
}
