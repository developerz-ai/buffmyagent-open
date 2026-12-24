//! A core over the browser of [`super`], and one call through it.

use std::cell::Cell;

use bma_core_wasm::Core;
use bma_vault::Injection;
use serde_json::Value;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;

use super::{BOUND, NOW};

thread_local! {
    static SERIAL: Cell<u32> = const { Cell::new(0) };
}

/// The canary, assembled at run time: never a constant in the module's data.
pub fn canary() -> String {
    ["can", "ary-", "wasm-", "7f3e9a"].concat()
}

/// A change to the base request.
pub type Edit = Box<dyn FnOnce(&mut Value)>;

pub struct World {
    pub core: Core,
    pub item: Value,
}

pub async fn world(secret: &str) -> World {
    world_with(secret.as_bytes(), Injection::Bearer, &JsValue::TRUE).await
}

/// A core whose host states `persistent` of its nonce store, and `value` sealed for `inject`.
pub async fn world_with(value: &[u8], inject: Injection, persistent: &JsValue) -> World {
    super::install_world();
    let device = super::make_device().await;
    let public = super::device_public(&device);
    let writer = super::writer();
    let host = super::make_host(&device, (NOW * 1000) as f64, persistent);
    let config = super::config(&public, &writer, &crate::parity::gates());
    let core = Core::new(host, &config).unwrap();
    let item = super::sealed(&writer, &public, value, inject);
    World { core, item }
}

pub async fn run(world: &World, edit: impl FnOnce(&mut Value)) -> (Value, String) {
    let serial = SERIAL.with(|s| {
        s.set(s.get() + 1);
        s.get()
    });
    let mut request = super::request(serial, &format!("https://{BOUND}/v1/items"), &world.item);
    edit(&mut request);
    let answered = JsFuture::from(world.core.run(request.to_string()))
        .await
        .unwrap();
    let text = answered.as_string().unwrap();
    (serde_json::from_str(&text).unwrap(), text)
}

pub fn received() -> Vec<Value> {
    serde_json::from_str(&super::received_json()).unwrap()
}
