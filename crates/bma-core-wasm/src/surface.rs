//! The exported surface: [`Core`]. Built once by the worker, with its host and configuration;
//! [`Core::run`] takes one `ExecRequest` v1 as JSON text and answers a promise of the
//! `ExecResult` v1 JSON text. The request carries no secret (values arrive sealed in `items`) and
//! the result carries none (scrubbed).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::{Gate, GateSet, Pins};
use bma_resolve::Cache;
use bma_types::{Code, OrgId};
use bma_vault::TrustedSigners;
use bma_vault::hpke::{PublicKeyBytes, check_public_key};
use js_sys::Promise;
use serde::Deserialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::host::Host;

/// What the worker configures the core with. Public keys only: never a private key or value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The org this device is enrolled in: a request for another is refused.
    org: OrgId,
    /// The device key's public half, uncompressed SEC1, base64url: wraps are made to it.
    device_public: String,
    /// The writers' signing keys pinned at pairing, base64url: an item signed by anyone else is
    /// not opened.
    writers: Vec<String>,
    /// The approver pins (`pins.json` body), or none: no approver.
    #[serde(default)]
    pins: Option<Pins>,
    /// The gate set (`gates.json` body), or none: the built-in set.
    #[serde(default)]
    gates: Option<GateSet>,
}

/// The core's state, shared by the calls in flight.
pub(crate) struct Inner {
    pub(crate) host: Host,
    pub(crate) org: OrgId,
    pub(crate) device_public: PublicKeyBytes,
    pub(crate) writers: TrustedSigners,
    pub(crate) gate: Gate,
    pub(crate) cache: Cache,
    /// Single-use keys this worker claimed, with the Unix second they may be forgotten after.
    /// Claimed synchronously, before the host's store is awaited: two calls in flight in one
    /// worker cannot both pass between the store's read and its write.
    claimed: RefCell<HashMap<String, u64>>,
}

impl Inner {
    /// Claims `keys` until `until`: false when one is claimed already (none is then claimed).
    pub(crate) fn claim(&self, keys: &[String], until: u64, now: u64) -> bool {
        let mut claimed = self.claimed.borrow_mut();
        claimed.retain(|_, keep| *keep >= now);
        if keys.iter().any(|key| claimed.contains_key(key)) {
            return false;
        }
        for key in keys {
            claimed.insert(key.clone(), until);
        }
        true
    }
}

fn refuse(code: Code) -> JsError {
    JsError::new(code.as_str())
}

fn public_key(text: &str) -> Result<PublicKeyBytes, JsError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| refuse(Code::BrokerRequestInvalid))?;
    check_public_key(&bytes).map_err(refuse)
}

/// The browser core. See the module comment.
#[wasm_bindgen]
pub struct Core {
    inner: Rc<Inner>,
}

#[wasm_bindgen]
impl Core {
    /// A core over `host` (`now`, `deriveBits`, `nonces`; see [`crate::host`]) and `config`
    /// (JSON: `org`, `device_public`, `writers`, optional `pins` and `gates`).
    ///
    /// # Errors
    ///
    /// `X_BROKER_REQUEST_INVALID` for a configuration that does not read; a key that is not a
    /// P-256 point is `X_SECRET_VALUE_INVALID`.
    #[wasm_bindgen(constructor)]
    pub fn new(host: Host, config: &str) -> Result<Core, JsError> {
        let config: Config =
            serde_json::from_str(config).map_err(|_| refuse(Code::BrokerRequestInvalid))?;
        let mut writers = TrustedSigners::new();
        for writer in &config.writers {
            writers.trust(public_key(writer)?);
        }
        let inner = Inner {
            host,
            org: config.org,
            device_public: public_key(&config.device_public)?,
            writers,
            gate: crate::gate::trust(config.pins, config.gates),
            cache: Cache::new(),
            claimed: RefCell::new(HashMap::new()),
        };
        Ok(Self {
            inner: Rc::new(inner),
        })
    }

    /// Runs one `ExecRequest` v1 (JSON text). The promise resolves to the `ExecResult` v1 JSON
    /// text, a refusal included; it rejects only if the result cannot be written.
    pub fn run(&self, request: String) -> Promise {
        let inner = Rc::clone(&self.inner);
        future_to_promise(async move {
            let result = crate::run::run(&inner, request.as_bytes()).await;
            serde_json::to_string(&result)
                .map(|text| JsValue::from_str(&text))
                .map_err(|_| JsValue::from_str(Code::BrokerRequestInvalid.as_str()))
        })
    }
}
