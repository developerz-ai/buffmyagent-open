//! One hop under an [`InjectPlan`]: what [`crate::transport::drive`] sends when the call's
//! credential is a sealed form. The plan is applied to every hop from the fields themselves,
//! after the binding admitted that hop's URL, exactly as a single injection is.

use std::time::SystemTime;

use bma_types::Code;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use zeroize::Zeroizing;

use super::{InjectPlan, RequestBody, RequestParts, render};
use crate::error::Refusal;
use crate::headers::filter_request;
use crate::sigv4;
use crate::url::BoundUrl;

/// A hop with the plan written into it.
pub(crate) struct PlannedHop {
    /// The request target, path and query.
    pub target: Zeroizing<String>,
    /// Every header to send.
    pub headers: HeaderMap,
    /// The body.
    pub body: Bytes,
}

impl InjectPlan<'_> {
    /// Writes the plan into the caller's request to `url` as the first hop will: a request the
    /// rules cannot be written into (a body that is not JSON, a path too short) is refused before
    /// its approval is spent. Returns the body as it will be sent, sealed values in it.
    ///
    /// # Errors
    ///
    /// As the first hop: the header rules' refusal, or [`InjectPlan::apply`]'s.
    pub fn rehearse(
        &self,
        method: &Method,
        url: &BoundUrl,
        headers: &[(String, String)],
        body: &Bytes,
        time: SystemTime,
    ) -> Result<Bytes, Refusal> {
        let (headers, _) = filter_request(headers, &self.reserved_headers())?;
        let hop = self.hop(method, url, &headers, body, time)?;
        Ok(hop.body)
    }

    /// Writes the plan into one hop to `url`, which the binding has admitted: `headers` are the
    /// caller's after the header rules (and the transport's own), `body` the caller's body.
    ///
    /// # Errors
    ///
    /// As [`InjectPlan::apply`]; `X_HOST_URL_INVALID` for a caller header that is not text;
    /// `X_SECRET_FORMAT_UNSUPPORTED` for a rendered value that cannot be a header.
    pub(crate) fn hop(
        &self,
        method: &Method,
        url: &BoundUrl,
        headers: &HeaderMap,
        body: &Bytes,
        time: SystemTime,
    ) -> Result<PlannedHop, Refusal> {
        let text = |value: &HeaderValue| value.to_str().map(str::to_owned);
        let pairs = headers
            .iter()
            .map(|(name, value)| Ok((name.as_str().to_owned(), text(value)?)))
            .collect::<Result<Vec<_>, http::header::ToStrError>>()
            .map_err(|_| Refusal::from(Code::HostUrlInvalid))?;
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let sent = (!body.is_empty()).then(|| RequestBody {
            content_type: content_type.unwrap_or_default().to_owned(),
            bytes: Zeroizing::new(body.to_vec()),
        });
        let mut parts = RequestParts::new(method.clone(), url, pairs, sent);
        self.apply(&mut parts)?;
        let target = parts.target();
        let body = match parts.take_body() {
            // The buffer the rules wrote, not a copy: it wipes itself once the body is sent.
            Some(written) => Bytes::from_owner(written.bytes),
            None => body.clone(),
        };
        let reserved = self.reserved_headers();
        let mut out = HeaderMap::with_capacity(parts.headers().len());
        for (name, value) in parts.headers() {
            let written = reserved.contains(&name.as_str());
            set(&mut out, name, value.as_bytes(), written)?;
        }
        if let Some(login) = self.sigv4() {
            let pairs: Vec<(String, String)> = parts
                .headers()
                .iter()
                .map(|(name, value)| (name.clone(), value.to_string()))
                .collect();
            let (path, query) = match target.split_once('?') {
                Some((path, query)) => (path, Some(query)),
                None => (target.as_str(), None),
            };
            let authority = url.authority();
            let request = sigv4::Request {
                method: method.as_str(),
                authority: &authority,
                path,
                query,
                headers: &pairs,
                payload: sigv4::Payload::for_body(&body),
                region: &login.region,
                service: &login.service,
                time,
            };
            for (name, value) in render::sigv4_sign(login, &request)? {
                set(&mut out, &name, value.as_bytes(), true)?;
            }
        }
        Ok(PlannedHop {
            target,
            headers: out,
            body,
        })
    }
}

/// Adds a header (a caller may send one name twice); one the plan wrote is marked sensitive, so
/// HTTP/2 never indexes it, and replaces any other of its name.
fn set(headers: &mut HeaderMap, name: &str, value: &[u8], written: bool) -> Result<(), Code> {
    let name =
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| Code::SecretFormatUnsupported)?;
    let mut value = HeaderValue::from_bytes(value).map_err(|_| Code::SecretFormatUnsupported)?;
    value.set_sensitive(written);
    if written {
        headers.insert(name, value);
    } else {
        headers.append(name, value);
    }
    Ok(())
}
