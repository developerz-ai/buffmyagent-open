//! The browser around the core in `tests/web.rs`: a device key in WebCrypto (non-extractable,
//! as in the extension), a host over a `chrome.storage` stub, recorders for `console`,
//! `postMessage` and runtime messages, a `fetch` double, and sealed items and requests built with
//! the vault's own writer. Made-up values and `example.com` hosts only.
//!
//! The `fetch` double stands in for the network: a test page cannot reach a local TLS server
//! with a private CA. It records every call (the "bound server" receives what it records) and
//! answers as a server would. For a redirect it answers what the browser answers to
//! `redirect: "manual"`, an `opaqueredirect` response with nothing in it: whether a real browser
//! ever follows a redirect under that mode is the browser's behaviour, not tested here.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod world;

use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::GateSet;
use bma_types::{Code, ItemId, OrgId};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, Random, SecretValue, UserVaultKey,
    write_version,
};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen(inline_js = r#"
let received = [];
let logged = [];
let messages = [];
let mode = "ok";
let encoded = null;

export async function makeDevice() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const derive = async (enc) => {
    const peer = await crypto.subtle.importKey("raw", enc, { name: "ECDH", namedCurve: "P-256" }, false, []);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, pair.privateKey, 256));
  };
  return { pub, derive };
}

export function installWorld() {
  const data = {};
  globalThis.chrome = {
    storage: { session: {
      data,
      get: async (keys) => Object.fromEntries(keys.filter((k) => k in data).map((k) => [k, data[k]])),
      set: async (items) => { Object.assign(data, items); },
    } },
    runtime: { sendMessage: (m) => { messages.push(JSON.stringify(m)); } },
  };
  globalThis.postMessage = (m) => { messages.push(JSON.stringify(m)); };
  for (const level of ["log", "info", "warn", "error", "debug", "trace"]) {
    const original = console[level];
    console[level] = (...args) => { logged.push(args.map(String).join(" ")); original.apply(console, args); };
  }
  globalThis.fetch = async (url, init) => {
    const headers = new Headers(init.headers);
    received.push({
      url, method: init.method, redirect: init.redirect, credentials: init.credentials,
      cache: init.cache, referrerPolicy: init.referrerPolicy, signal: !!init.signal,
      headers: Array.from(headers.entries()),
    });
    if (mode === "encoded") {
      const echo = headers.get("authorization") || "none";
      return new Response(new Blob([encoded.start, JSON.stringify({ echo })]), {
        status: 200, headers: { "content-type": "application/json", "content-encoding": encoded.name },
      });
    }
    if (mode === "redirect") {
      return { type: "opaqueredirect", status: 0, headers: new Headers(), body: null };
    }
    const echo = headers.get("authorization") || "none";
    return new Response(JSON.stringify({ echo }), {
      status: 200, headers: { "content-type": "application/json", "x-request-id": echo },
    });
  };
}

export function setMode(next) { mode = next; received = []; }
// The body as it came: `start`, then the echo, under `content-encoding: name`.
export function setEncoded(name, start) { setMode("encoded"); encoded = { name, start }; }
export function receivedJson() { return JSON.stringify(received); }
export function loggedJson() { return JSON.stringify(logged); }
export function messagesJson() { return JSON.stringify(messages); }

const timeout = AbortSignal.timeout;
export function setTimeoutSupport(on) { AbortSignal.timeout = on ? timeout : undefined; }

export function makeHost(device, nowMs, persistent) {
  const session = globalThis.chrome.storage.session;
  return {
    now: () => nowMs,
    deriveBits: device.derive,
    nonces: {
      persistent,
      has: async (keys) => Object.keys(await session.get(keys)).length > 0,
      put: async (keys, until) => session.set(Object.fromEntries(keys.map((k) => [k, until]))),
    },
  };
}

export function devicePublic(device) { return device.pub; }

export function reachableContains(needle, maxDepth) {
  const seen = new Set();
  const skip = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v) || v instanceof WebAssembly.Memory;
  const walk = (value, depth) => {
    if (typeof value === "string") return value.includes(needle);
    if (value === null || (typeof value !== "object" && typeof value !== "function")) return false;
    if (depth > maxDepth || seen.has(value) || skip(value)) return false;
    seen.add(value);
    for (const key of Object.keys(value)) {
      let child;
      try { child = value[key]; } catch (_) { continue; }
      if (walk(child, depth + 1)) return true;
    }
    return false;
  };
  return walk(globalThis, 0);
}
"#)]
extern "C" {
    #[wasm_bindgen(js_name = makeDevice)]
    pub async fn make_device() -> JsValue;
    #[wasm_bindgen(js_name = installWorld)]
    pub fn install_world();
    #[wasm_bindgen(js_name = setMode)]
    pub fn set_mode(mode: &str);
    #[wasm_bindgen(js_name = setEncoded)]
    pub fn set_encoded(name: &str, start: Vec<u8>);
    #[wasm_bindgen(js_name = receivedJson)]
    pub fn received_json() -> String;
    #[wasm_bindgen(js_name = loggedJson)]
    pub fn logged_json() -> String;
    #[wasm_bindgen(js_name = messagesJson)]
    pub fn messages_json() -> String;
    #[wasm_bindgen(js_name = makeHost)]
    pub fn make_host(
        device: &JsValue,
        now_ms: f64,
        persistent: &JsValue,
    ) -> bma_core_wasm::host::Host;
    #[wasm_bindgen(js_name = setTimeoutSupport)]
    pub fn set_timeout_support(on: bool);
    #[wasm_bindgen(js_name = devicePublic)]
    pub fn device_public(device: &JsValue) -> Vec<u8>;
    #[wasm_bindgen(js_name = reachableContains)]
    pub fn reachable_contains(needle: &str, max_depth: u32) -> bool;
}

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
pub const NOW: u64 = 1_900_000_000;
pub const BOUND: &str = "api.example.com";

/// Not random: the item's test bytes only.
pub struct Counter(pub u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        for byte in out {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

pub fn writer() -> UserVaultKey {
    UserVaultKey::generate(&mut Counter(0x33)).unwrap()
}

pub fn item_id() -> ItemId {
    ItemId::from_str("0192f0c0-7777-7000-8000-000000000001").unwrap()
}

/// The core's configuration: the device's public key, the one writer and the gate set.
pub fn config(device: &[u8], writer: &UserVaultKey, gates: &GateSet) -> String {
    json!({
        "org": ORG,
        "device_public": URL_SAFE_NO_PAD.encode(device),
        "writers": [URL_SAFE_NO_PAD.encode(writer.public().signing)],
        "gates": gates,
    })
    .to_string()
}

/// A private-vault value bound to `api.example.com` for `inject`, wrapped to `device`.
pub fn sealed(writer: &UserVaultKey, device: &[u8], value: &[u8], inject: Injection) -> Value {
    let plain = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: vec![BOUND.to_owned()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject,
        tags: vec![],
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: OrgId::from_str(ORG).unwrap(),
        item: item_id(),
        version: 1,
    };
    let device: [u8; 65] = device.try_into().unwrap();
    let version = write_version(writer, &address, &plain, &[device], &mut Counter(7)).unwrap();
    json!({
        "item_id": item_id().to_string(),
        "version": 1,
        "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&version.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&version.wraps[0]),
        "signer": URL_SAFE_NO_PAD.encode(version.signer),
        "signature": URL_SAFE_NO_PAD.encode(&version.signature),
    })
}

/// An `http` request for `url` on the connection bound to `api.example.com`, carrying `item`.
pub fn request(serial: u32, url: &str, item: &Value) -> Value {
    json!({
        "v": 1,
        "id": format!("01JDZ8Y4W6T3V5Q2N7K9{serial:06}"),
        "org": ORG,
        "project": { "id": PROJECT, "ref": "acme/app" },
        "actor": { "person": PERSON, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": CONNECTION,
            "kind": "http",
            "scope": {},
            "hosts": [BOUND],
            "secret": {
                "reference": "bma://api-key",
                "item": item_id().to_string(),
                "fallback": [],
                "revoked": false,
                "expires_at": null
            }
        },
        "items": [item],
        "request": { "method": "GET", "url": url, "headers": [], "body_b64": null },
        "limits": {},
        "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        "exp": NOW + 300
    })
}
