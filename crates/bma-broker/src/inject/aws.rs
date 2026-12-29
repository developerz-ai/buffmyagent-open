//! The `aws_sigv4` injection: the keys a sealed value holds, and the headers they sign. The value is
//! read in `inject.rs`.

use bma_types::Code;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Outgoing, set};
use crate::sigv4;

/// The keys, as the value holds them.
#[derive(Deserialize)]
pub(crate) struct AwsValue {
    pub(crate) access_key_id: Zeroizing<String>,
    pub(crate) secret_access_key: Zeroizing<String>,
    pub(crate) session_token: Option<Zeroizing<String>>,
}

/// Signs `request` with the keys of `value` and writes the headers of the signature into it.
pub(super) fn sign(
    value: &AwsValue,
    region: &str,
    service: &str,
    request: &mut Outgoing<'_>,
) -> Result<(), Code> {
    let headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(name, value)| {
            Ok((
                name.as_str().to_owned(),
                value.to_str().map_err(|_| Code::HostUrlInvalid)?.to_owned(),
            ))
        })
        .collect::<Result<_, Code>>()?;
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (request.target.as_str(), None),
    };
    let authority = request.url.authority();
    let signed = sigv4::sign(
        &sigv4::Request {
            method: request.method.as_str(),
            authority: &authority,
            path,
            query,
            headers: &headers,
            payload: sigv4::Payload::for_body(request.body),
            region,
            service,
            time: request.time,
        },
        &sigv4::Keys {
            access_key_id: &value.access_key_id,
            secret_access_key: value.secret_access_key.as_bytes(),
            session_token: value.session_token.as_deref().map(String::as_str),
        },
    )?;
    for (name, value) in signed {
        set(&mut request.headers, &name, value.as_bytes())?;
    }
    Ok(())
}
