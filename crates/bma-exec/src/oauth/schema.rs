//! The JSON Schema of the OAuth custody messages, generated from the serde types. The committed
//! copy is `proto/oauth.v1.schema.json`; `tests/oauth_schema.rs` fails when it differs from
//! [`render`], and `BMA_PROTO_WRITE=1 cargo test -p bma-exec --test oauth_schema` rewrites it
//! and its hash.

use schemars::generate::SchemaSettings;
use serde_json::{Value, json};

use crate::oauth::message::{ExchangeRequest, ForgetRequest, Forgotten, RefreshRequest, TokenRef};

/// The schema document: the five messages under `$defs`, `oneOf` them, and which is which under
/// `x-messages`.
#[must_use]
pub fn generate() -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let messages = [
        (
            "exchange",
            "request",
            generator.subschema_for::<ExchangeRequest>(),
        ),
        (
            "refresh",
            "request",
            generator.subschema_for::<RefreshRequest>(),
        ),
        (
            "forget",
            "request",
            generator.subschema_for::<ForgetRequest>(),
        ),
        (
            "exchange, refresh",
            "answer",
            generator.subschema_for::<TokenRef>(),
        ),
        ("forget", "answer", generator.subschema_for::<Forgotten>()),
    ];
    let defs: serde_json::Map<String, Value> = generator.take_definitions(true);
    let one_of: Vec<Value> = messages
        .iter()
        .map(|(_, _, schema)| schema.clone().to_value())
        .collect();
    let index: Vec<Value> = messages
        .iter()
        .map(|(call, side, schema)| json!({ "call": call, "side": side, "ref": schema.clone().to_value()["$ref"] }))
        .collect();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/developerz-ai/buffmyagent-open/proto/oauth.v1.schema.json",
        "title": "Upstream OAuth custody messages v1",
        "oneOf": one_of,
        "x-messages": index,
        "$defs": defs,
    })
}

/// [`generate`] as the committed text: pretty, one trailing newline.
#[must_use]
pub fn render() -> String {
    let mut text = serde_json::to_string_pretty(&generate()).unwrap_or_default();
    text.push('\n');
    text
}
