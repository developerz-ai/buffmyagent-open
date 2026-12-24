//! The browser [`Transport`] (104/23 point 4): one `fetch` per admitted hop, and a body read as a
//! stream through the shared [`Pipe`] (decoded size cap, redactor).
//!
//! `fetch(url, { method, headers, body, redirect: "manual", credentials: "omit", cache:
//! "no-store", referrerPolicy: "no-referrer", signal })`. The URL is the [`BoundUrl`]'s
//! serialization (its authority, then the hop's target; the extension's set has no `query`
//! injection, because the page's timing records keep every address). Every
//! check ran before this file, in `bma_broker::transport::drive`: binding, scope, the capability
//! set's header rules (a header the browser forbids is refused there, never dropped here), the
//! injection. IP literals and internal names were refused before that, by the request-level
//! capability check. `fetch` is read from the global object at each call, so a page that replaced
//! it is what gets called: the extension's rule (105/21) is that the worker calls `fetch` only
//! through this module.
//!
//! Redirects: the browser follows them where the worker cannot inspect them, so none is
//! followed. The spec names `redirect: "error"`; in Chrome that rejects with the same `TypeError`
//! as a network failure, so the core could not say `X_HOST_REDIRECT_UNBOUND`. `"manual"` never
//! follows either and answers an `opaqueredirect` response with nothing in it, which this file
//! refuses as `X_HOST_REDIRECT_UNBOUND`. Open point for 105/21 to confirm against the store's
//! review (the choice is one constant, [`REDIRECT`]).
//!
//! The one unavoidable copy: `fetch` takes its headers from JavaScript, so the injected value
//! becomes a JavaScript string in the `Headers` object built here for the length of the call. JavaScript strings cannot be wiped. The worker is
//! therefore inside the credential boundary; pages, the popup, storage, logs and messages are not.

use bma_broker::transport::{Answer, Hop, Transport};
use bma_broker::{Capability, Pipe, Refusal};
use bma_types::Code;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use js_sys::{Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// The redirect mode. See the module comment.
pub const REDIRECT: &str = "manual";

#[wasm_bindgen]
extern "C" {
    /// The global object of whatever scope runs the module.
    type Global;

    #[wasm_bindgen(method, structural, catch)]
    fn fetch(this: &Global, url: &str, init: &Object) -> Result<Promise, JsValue>;

    #[wasm_bindgen(js_namespace = AbortSignal, js_name = timeout, catch)]
    fn abort_after(ms: f64) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_name = Headers)]
    type JsHeaders;

    #[wasm_bindgen(constructor, js_class = "Headers")]
    fn new() -> JsHeaders;

    #[wasm_bindgen(method, structural, catch)]
    fn append(this: &JsHeaders, name: &str, value: &str) -> Result<(), JsValue>;

    /// A `Response`, read by property: a test double may be a plain object.
    type FetchResponse;

    #[wasm_bindgen(method, structural, getter, js_name = type)]
    fn kind(this: &FetchResponse) -> JsValue;

    #[wasm_bindgen(method, structural, getter)]
    fn status(this: &FetchResponse) -> JsValue;

    #[wasm_bindgen(method, structural, getter)]
    fn headers(this: &FetchResponse) -> JsValue;

    #[wasm_bindgen(method, structural, getter)]
    fn body(this: &FetchResponse) -> JsValue;

    type Stream;

    #[wasm_bindgen(method, structural, catch, js_name = getReader)]
    fn get_reader(this: &Stream) -> Result<Reader, JsValue>;

    /// A `ReadableStreamDefaultReader`.
    pub type Reader;

    #[wasm_bindgen(method, structural, catch)]
    fn read(this: &Reader) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, structural)]
    fn cancel(this: &Reader) -> Promise;
}

/// One call's `fetch`es, under one abort signal: the call's time cap.
pub(crate) struct FetchTransport {
    signal: JsValue,
}

impl FetchTransport {
    /// A transport whose requests and bodies are aborted after `deadline_ms`.
    ///
    /// # Errors
    ///
    /// `X_HELPER_UNSUPPORTED`, `meta.capability` `response_cap`, in a scope without
    /// `AbortSignal.timeout`: a call with no time limit is not sent.
    pub(crate) fn new(deadline_ms: u64) -> Result<Self, Refusal> {
        abort_after(deadline_ms as f64)
            .ok()
            .filter(JsValue::is_object)
            .map(|signal| Self { signal })
            .ok_or_else(|| Capability::ResponseCap.refusal())
    }
}

fn set(init: &Object, key: &str, value: &JsValue) {
    // Setting a property on a fresh plain object does not fail.
    let _set = Reflect::set(init, &JsValue::from_str(key), value);
}

impl Transport for FetchTransport {
    type Stream = Option<Reader>;

    fn defaults(&self, _headers: &mut HeaderMap) {}

    async fn send(&mut self, hop: Hop<'_>) -> Result<Answer<Self::Stream>, Refusal> {
        let url = format!("https://{}{}", hop.url.authority(), hop.target);
        let headers = JsHeaders::new();
        for (name, value) in &hop.headers {
            let value = value.to_str().map_err(|_| Code::HostUrlInvalid)?;
            headers.append(name.as_str(), value).map_err(|_| {
                Refusal::from(Code::HostUrlInvalid).with_meta("header", name.as_str())
            })?;
        }
        let init = Object::new();
        set(&init, "method", &JsValue::from_str(hop.method.as_str()));
        set(&init, "headers", &headers);
        if !hop.body.is_empty() {
            set(&init, "body", &Uint8Array::from(hop.body.as_ref()));
        }
        set(&init, "redirect", &JsValue::from_str(REDIRECT));
        set(&init, "credentials", &JsValue::from_str("omit"));
        set(&init, "cache", &JsValue::from_str("no-store"));
        set(&init, "referrerPolicy", &JsValue::from_str("no-referrer"));
        set(&init, "signal", &self.signal);
        let global: Global = js_sys::global().unchecked_into();
        let sent = global
            .fetch(&url, &init)
            .map_err(|_| Code::HostUnreachable)?;
        // Both live only for this call: dropped here, the strings they hold go to the collector.
        drop((headers, init, url));
        let response: FetchResponse = JsFuture::from(sent)
            .await
            .map_err(|error| Refusal::from(failure(&error)))?
            .unchecked_into();
        if response.kind().as_string().as_deref() == Some("opaqueredirect") {
            return Err(Code::HostRedirectUnbound.into());
        }
        let status = response
            .status()
            .as_f64()
            .filter(|s| (100.0..=599.0).contains(s))
            .ok_or(Code::HostUnreachable)? as u16;
        let headers = head(&response.headers());
        let body = response.body();
        let reader = if body.is_null() || body.is_undefined() {
            None
        } else {
            let stream: Stream = body.unchecked_into();
            Some(stream.get_reader().map_err(|_| Code::HostUnreachable)?)
        };
        Ok(Answer {
            status,
            headers,
            body: reader,
        })
    }
}

/// An abort is the time cap; anything else the browser will not explain further.
fn failure(error: &JsValue) -> Code {
    let name = Reflect::get(error, &JsValue::from_str("name")).ok();
    match name.and_then(|name| name.as_string()).as_deref() {
        Some("TimeoutError" | "AbortError") => Code::HostTimeout,
        _ => Code::HostUnreachable,
    }
}

/// The response headers as the shared code reads them. A name or value `http` cannot hold is
/// left out: the allow list would drop it anyway.
fn head(headers: &JsValue) -> HeaderMap {
    let mut map = HeaderMap::new();
    let Ok(Some(pairs)) = js_sys::try_iter(headers) else {
        return map;
    };
    for pair in pairs.flatten() {
        let name = Reflect::get(&pair, &JsValue::from(0))
            .ok()
            .and_then(|v| v.as_string());
        let value = Reflect::get(&pair, &JsValue::from(1))
            .ok()
            .and_then(|v| v.as_string());
        if let (Some(name), Some(value)) = (name, value)
            && let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&value),
            )
        {
            map.append(name, value);
        }
    }
    map
}

/// Reads `reader` to its end through `pipe`: decoded size cap, redactor. The browser has already
/// decoded the body, so the pipe's decoder is the identity. Past the cap the stream is cancelled.
///
/// # Errors
///
/// `X_HOST_RESPONSE_TOO_LARGE`, `X_HOST_TIMEOUT` (the call's signal), `X_HOST_UNREACHABLE`.
pub(crate) async fn read_body(reader: Option<Reader>, pipe: &mut Pipe) -> Result<Bytes, Code> {
    let mut out = Vec::new();
    if let Some(reader) = reader {
        loop {
            let read = reader.read().map_err(|_| Code::HostUnreachable)?;
            let chunk = JsFuture::from(read)
                .await
                .map_err(|error| failure(&error))?;
            let done = Reflect::get(&chunk, &JsValue::from_str("done"))
                .ok()
                .and_then(|done| done.as_bool())
                .unwrap_or(true);
            if done {
                break;
            }
            let value = Reflect::get(&chunk, &JsValue::from_str("value"))
                .map_err(|_| Code::HostUnreachable)?;
            let bytes = Uint8Array::new(&value).to_vec();
            match pipe.push(&bytes) {
                Ok(clean) => out.extend_from_slice(&clean),
                Err(code) => {
                    let _cancelled = reader.cancel();
                    return Err(code);
                }
            }
        }
    }
    out.extend_from_slice(&pipe.finish()?);
    Ok(Bytes::from(out))
}
