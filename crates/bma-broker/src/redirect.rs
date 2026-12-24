//! The redirect rules: which responses are followed, with which method and body. The binding,
//! scope and address checks of the new URL run in the fetch loop, before anything is sent.

use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::limits::REPLAYABLE_BODY_BYTES;
use crate::url::BoundUrl;

/// Redirects followed before [`Code::HostRedirectLimit`].
pub const MAX_REDIRECTS: usize = 5;

/// What to do with a response.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Return this response as the result.
    Stop,
    /// Send again, to `url`, with `method` and `body`.
    Follow {
        /// The new URL, parsed with the same rules as the first.
        url: BoundUrl,
        /// The method for the new request.
        method: Method,
        /// The body for the new request.
        body: Bytes,
    },
}

/// Decides the next hop. `pinned` is true when the request must never be re-sent to a new URL
/// (it carries an approval proof, a gate matched a method other than `GET` or `HEAD`, or a rule
/// of its sealed form writes into the path or the body): the redirect response is the result.
/// 303, and 301 or 302 on a non-`GET`, switch to `GET` with no body. 307 and 308 keep method and body only when the body is replayable (at most 1 MiB).
pub fn next_hop(
    status: u16,
    location: Option<&str>,
    current: &BoundUrl,
    method: &Method,
    body: &Bytes,
    pinned: bool,
) -> Result<Next, Code> {
    let Some(location) = location.filter(|_| matches!(status, 301 | 302 | 303 | 307 | 308)) else {
        return Ok(Next::Stop);
    };
    if pinned {
        return Ok(Next::Stop);
    }
    let safe = *method == Method::GET || *method == Method::HEAD;
    let (method, body) = match status {
        303 if *method != Method::HEAD => (Method::GET, Bytes::new()),
        301 | 302 if !safe => (Method::GET, Bytes::new()),
        307 | 308 if body.len() as u64 > REPLAYABLE_BODY_BYTES => return Ok(Next::Stop),
        _ => (method.clone(), body.clone()),
    };
    let url = current.join(location)?;
    Ok(Next::Follow { url, method, body })
}
