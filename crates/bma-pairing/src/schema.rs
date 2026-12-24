//! The JSON Schema of the enrolment answers ([`crate::wire`]). The committed copy is
//! `proto/enrolment.v1.schema.json`; `tests/enrolment_schema.rs` fails when it differs from
//! [`render`] or from what the reader accepts, and `BMA_PROTO_WRITE=1 cargo test -p bma-pairing
//! --test enrolment_schema` rewrites it and its hash.
//!
//! The approval types nested in an answer are written out here, so `bma-approval` needs no schema
//! dependency; the same test compares them with the types member by member.

use schemars::generate::SchemaSettings;
use schemars::{Schema, SchemaGenerator, json_schema};
use serde_json::{Map, Value, json};

use crate::wire::{Minted, POLL_PATH, Polled, REFUSALS, START_PATH, Started, TOKEN_PATH};

/// The schema document: the answers under `$defs`, `oneOf` them, and which path answers which
/// under `x-messages`. A refusal comes from any of the enrolment paths.
#[must_use]
pub fn generate() -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let answers = [
        (START_PATH, generator.subschema_for::<Started>()),
        (POLL_PATH, generator.subschema_for::<Polled>()),
        (TOKEN_PATH, generator.subschema_for::<Minted>()),
    ]
    .map(|(path, schema)| (json!(path), schema.to_value()));
    let mut defs: Map<String, Value> = generator.take_definitions(true);
    defs.insert("Refused".to_owned(), refused());
    let refusal = (Value::Null, json!({ "$ref": "#/$defs/Refused" }));
    let messages: Vec<(Value, Value)> = answers.into_iter().chain([refusal]).collect();
    let one_of: Vec<&Value> = messages.iter().map(|(_, schema)| schema).collect();
    let index: Vec<Value> = messages
        .iter()
        .map(|(path, schema)| json!({ "path": path, "ref": schema["$ref"] }))
        .collect();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/developerz-ai/buffmyagent-open/proto/enrolment.v1.schema.json",
        "title": "Helper enrolment answers v1",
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

/// A call one of the paths refused. Members beside `code` are for people and not read.
fn refused() -> Value {
    json!({
        "description": "A refused call: any status but 2xx.",
        "type": "object",
        "properties": { "code": { "type": "string", "enum": REFUSALS.map(|code| code.as_str()) } },
        "required": ["code"],
    })
}

/// An object of exactly these members, the first `required` of them always there.
fn exactly<const N: usize>(required: usize, members: [(&str, Value); N]) -> Value {
    let names: Vec<&str> = members
        .iter()
        .take(required)
        .map(|(name, _)| *name)
        .collect();
    let properties: Map<String, Value> = members
        .iter()
        .map(|(name, schema)| ((*name).to_owned(), schema.clone()))
        .collect();
    json!({
        "type": "object",
        "properties": properties,
        "required": names,
        "additionalProperties": false,
    })
}

/// `schema`, or `null` for a member that is not set.
fn or_null(schema: &Value) -> Value {
    json!({ "anyOf": [schema, { "type": "null" }] })
}

/// `bma_approval::approvers::Signature`, or `null` for a `--code-file` enrolment.
pub(crate) fn signature_or_null(_: &mut SchemaGenerator) -> Schema {
    let text = json!({ "type": "string" });
    let signature = exactly(
        4,
        [
            (
                "fmt",
                json!({ "type": "string", "enum": ["webauthn", "p256"] }),
            ),
            ("user", text.clone()),
            ("key", text.clone()),
            ("sig", text.clone()),
            ("nonce32", or_null(&text)),
            ("authenticatorData", or_null(&text)),
            ("clientDataJSON", or_null(&text)),
        ],
    );
    json_schema!({ "anyOf": [signature, { "type": "null" }] })
}

/// `bma_approval::GateSet`.
pub(crate) fn gate_set(_: &mut SchemaGenerator) -> Schema {
    let text = json!({ "type": "string" });
    let count = |max: u64| json!({ "type": "integer", "minimum": 0, "maximum": max });
    let rule = exactly(
        6,
        [
            ("id", text.clone()),
            ("class", text),
            ("match", rule_match()),
            (
                "level",
                json!({ "type": "string", "enum": ["consent", "signed"] }),
            ),
            ("tier", json!({ "type": "string", "enum": ["low", "high"] })),
            ("quorum", count(u8::MAX.into())),
        ],
    );
    let set = exactly(
        3,
        [
            ("rev", count(u64::MAX)),
            ("rules", json!({ "type": "array", "items": rule })),
            (
                "consent_from_cloud",
                json!({ "type": "string", "enum": ["honour", "refuse"] }),
            ),
        ],
    );
    Schema::try_from(set).unwrap_or_default()
}

/// `bma_approval::matcher::Match`: every member may be absent.
fn rule_match() -> Value {
    let text = json!({ "type": "string" });
    let words = || or_null(&json!({ "type": "array", "items": { "type": "string" } }));
    let flag = || or_null(&json!({ "type": "boolean" }));
    let part = |schema: Value| or_null(&schema);
    exactly(
        0,
        [
            ("kind", words()),
            ("effect", words()),
            ("tokenKind", words()),
            (
                "connection",
                part(exactly(
                    0,
                    ["ids", "types", "tagsAny", "tagsNone", "environment"].map(|m| (m, words())),
                )),
            ),
            ("projects", words()),
            ("agentDefinitions", words()),
            (
                "http",
                part(exactly(
                    0,
                    ["methods", "hosts", "paths", "segmentAny", "headerNameAny"]
                        .map(|m| (m, words())),
                )),
            ),
            (
                "sql",
                part(exactly(
                    0,
                    [
                        ("classes", words()),
                        ("statements", words()),
                        ("objects", words()),
                        ("unbounded", flag()),
                    ],
                )),
            ),
            (
                "mcp",
                part(exactly(0, ["tools", "toolWordAny"].map(|m| (m, words())))),
            ),
            (
                "extracted",
                part(exactly(
                    0,
                    [
                        ("amountGteMinor", or_null(&json!({ "type": "integer" }))),
                        ("currency", words()),
                        ("targetEnvIn", words()),
                        ("targetEnvAbsent", flag()),
                        ("graphqlOperationAny", words()),
                    ],
                )),
            ),
            ("secretTagsAny", words()),
            ("tainted", flag()),
            (
                "time",
                part(exactly(
                    4,
                    [
                        ("tz", text.clone()),
                        (
                            "days",
                            json!({ "type": "array", "items": { "type": "integer", "minimum": 0, "maximum": 255 } }),
                        ),
                        ("from", text.clone()),
                        ("to", text),
                    ],
                )),
            ),
        ],
    )
}
