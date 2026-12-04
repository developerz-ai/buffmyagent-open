//! [`Call`]: one credentialed HTTP call as its caller states it, before any transport carries
//! it. Shared by the native [`Broker`](crate::Broker) and the WebAssembly core.

use std::time::SystemTime;

use bytes::Bytes;
use http::Method;

use crate::binding::Binding;
use crate::inject::Injection;
use crate::inject_plan::InjectPlan;
use crate::limits::Limits;
use crate::scope::Scope;
use crate::secret::SecretBytes;
use crate::url::BoundUrl;

/// A credential: the secret and how it enters the request.
#[derive(Clone, Copy)]
pub struct Credential<'a> {
    /// From the sealed item.
    pub injection: &'a Injection,
    /// The value.
    pub secret: &'a SecretBytes,
}

/// One call.
pub struct Call<'a> {
    /// The method.
    pub method: Method,
    /// The URL, parsed once.
    pub url: BoundUrl,
    /// The caller's headers, before the deny list.
    pub headers: Vec<(String, String)>,
    /// The request body.
    pub body: Bytes,
    /// From the sealed item.
    pub binding: &'a Binding,
    /// From the connection.
    pub scope: &'a Scope,
    /// The credential, if the connection has one.
    pub credential: Option<Credential<'a>>,
    /// The inject plan of a sealed form (104/27), in place of `credential`: applied to every
    /// hop after the binding admitted it. A call with both is refused.
    pub plan: Option<&'a InjectPlan<'a>>,
    /// The request carries an approval proof: never re-sent to a new URL.
    pub approval: bool,
    /// A gate matched: a method other than `GET` or `HEAD` is never re-sent to a new URL.
    pub gate_matched: bool,
    /// Caps and timers.
    pub limits: Limits,
    /// `ExecRequest.session_tainted`.
    pub session_tainted: bool,
    /// Now, for signatures.
    pub time: SystemTime,
}
