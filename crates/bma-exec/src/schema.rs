//! The JSON Schema of the exec message, generated from the serde types. The committed copy is
//! `proto/exec.v1.schema.json`; a test fails when it differs from [`render`], and
//! `BMA_PROTO_WRITE=1 cargo test -p bma-exec --test schema_roundtrip` rewrites it and its hash.
//!
//! Also the schema-only stand-ins for types this crate borrows (`Scope`, `LimitsInput`, ids)
//! and the base64url field codec.

use std::borrow::Cow;

use bma_types::Code;
#[cfg(not(target_arch = "wasm32"))]
use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
#[cfg(not(target_arch = "wasm32"))]
use serde_json::{Value, json};

#[cfg(not(target_arch = "wasm32"))]
use crate::batch_message::{BatchResult, ExecBatch};
#[cfg(not(target_arch = "wasm32"))]
use crate::message::ExecRequest;
use crate::message::{HttpRequest, SqlRequest};
#[cfg(not(target_arch = "wasm32"))]
use crate::result::ExecResult;
#[cfg(not(target_arch = "wasm32"))]
use crate::work::Cancel;

/// Declares a string schema with a pattern, schema only.
macro_rules! pattern {
    ($(#[$doc:meta])* $name:ident, $pattern:literal) => {
        $(#[$doc])*
        pub struct $name;

        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({ "type": "string", "pattern": $pattern })
            }
        }
    };
}

pattern!(
    /// A UUID in its one canonical spelling.
    Uuid,
    "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
);
pattern!(
    /// A ULID: 26 characters of Crockford base32, upper case.
    RequestUlid,
    "^[0-7][0-9A-HJKMNP-TV-Z]{25}$"
);
pattern!(
    /// Base64url without padding.
    B64Url,
    "^[A-Za-z0-9_-]*$"
);
pattern!(
    /// `<org-slug>/<project-slug>`.
    ProjectRefSchema,
    "^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?/[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$"
);

/// `bma_broker::Scope` as JSON.
#[derive(JsonSchema)]
#[schemars(deny_unknown_fields)]
#[allow(dead_code)]
pub struct ScopeSchema {
    /// Upper-case methods. Empty: any.
    #[serde(default)]
    methods: Vec<String>,
    /// Path prefixes, matched segment by segment. Empty: any.
    #[serde(default)]
    path_prefixes: Vec<String>,
    /// `read` or `write` (default).
    #[serde(default)]
    mode: Option<ModeSchema>,
}

/// `bma_broker::Mode`.
#[derive(JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum ModeSchema {
    /// `GET`, `HEAD`, `OPTIONS` only.
    Read,
    /// What the scope lists.
    Write,
}

/// `bma_broker::LimitsInput` as JSON.
#[derive(JsonSchema)]
#[schemars(deny_unknown_fields)]
#[allow(dead_code)]
pub struct LimitsSchema {
    /// Response body cap, after decoding.
    max_response_bytes: Option<u64>,
    /// Inline result size.
    inline_bytes: Option<u64>,
    /// Idle between chunks.
    idle_ms: Option<u64>,
    /// Request body cap.
    request_body_bytes: Option<u64>,
    /// Whole call.
    deadline_ms: Option<u64>,
}

/// `connection.fields`: what `form::admit_plain` takes. `maxLength` counts characters where the
/// executor counts bytes, so it is the looser of the two.
pub struct PlainFields;

/// `bma_canon::is_unseen` as a pattern: each character is one of the three spaces, or none of the
/// categories, the property and the symbol the rule names.
const SHOWN: &str =
    "^(?:[ \\u00a0\\u202f]|[^\\p{C}\\p{Z}\\p{Default_Ignorable_Code_Point}\\u2800])*$";

impl JsonSchema for PlainFields {
    fn schema_name() -> Cow<'static, str> {
        "PlainFields".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Plain values by field name. Every character of a value shows: no control, format, private use or unassigned character, no line or paragraph separator, no default-ignorable character, no U+2800, and no white space but U+0020, U+00A0 and U+202F. The pattern is ECMA-262 and needs the `u` flag. The executor refuses two things more: a value over 4096 bytes of UTF-8 (`maxLength` counts characters), and a character its own version of Unicode does not have.",
            "type": "object",
            "maxProperties": bma_canon::MAX_FIELDS,
            "propertyNames": { "pattern": "^[a-z][a-z0-9_]{0,31}$" },
            "additionalProperties": {
                "type": "string",
                "maxLength": bma_canon::MAX_FIELD_VALUE,
                "pattern": SHOWN,
            },
        })
    }
}

/// `connection.s3` is there for kind `s3_presign`, and for no other.
pub fn s3_with_its_kind(schema: &mut Schema) {
    let object = schema.ensure_object();
    object.insert(
        "if".to_owned(),
        serde_json::json!({ "properties": { "kind": { "const": "s3_presign" } } }),
    );
    object.insert(
        "then".to_owned(),
        serde_json::json!({ "required": ["s3"], "properties": { "s3": { "type": "object" } } }),
    );
    object.insert(
        "else".to_owned(),
        serde_json::json!({ "properties": { "s3": { "type": "null" } } }),
    );
}

/// Open shapes, schema only.
pub mod opaque {
    use schemars::JsonSchema;

    use super::{HttpRequest, SqlRequest};

    /// A JSON object another plan owns.
    #[derive(JsonSchema)]
    #[allow(dead_code)]
    pub struct Object(serde_json::Map<String, serde_json::Value>);

    /// `request`: the shape the connection's kind takes.
    #[derive(JsonSchema)]
    #[serde(untagged)]
    #[allow(dead_code)]
    pub enum KindRequest {
        /// `http` and `mcp_http`.
        Http(HttpRequest),
        /// `sql`.
        Sql(SqlRequest),
        /// `s3_presign`.
        S3Presign(crate::presign_message::PresignRequest),
    }
}

/// A refusal code: one of `bma_types::Code::ALL`.
pub fn code_schema(_: &mut SchemaGenerator) -> Schema {
    let codes: Vec<&str> = Code::ALL.iter().map(|code| code.as_str()).collect();
    json_schema!({ "type": "string", "enum": codes })
}

/// Base64url without padding, for `#[serde(with = "b64")]` fields.
pub mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Decodes; anything but unpadded base64url is refused.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| serde::de::Error::custom("not base64url without padding"))
    }

    /// Encodes.
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }
}

/// The schema document: the messages under `$defs` (`ExecRequest`, `ExecResult`, and slice 19's
/// `ExecBatch`, `BatchResult` and `Cancel`), `oneOf` them.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn generate() -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let request = generator.subschema_for::<ExecRequest>();
    let result = generator.subschema_for::<ExecResult>();
    let batch = generator.subschema_for::<ExecBatch>();
    let batch_result = generator.subschema_for::<BatchResult>();
    let cancel = generator.subschema_for::<Cancel>();
    let defs: serde_json::Map<String, Value> = generator.take_definitions(true);
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/developerz-ai/buffmyagent-open/proto/exec.v1.schema.json",
        "title": "ExecRequest and ExecResult v1",
        "oneOf": [request, result, batch, batch_result, cancel],
        "$defs": defs,
    })
}

/// [`generate`] as the committed text: pretty, sorted keys, one trailing newline.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn render() -> String {
    let mut text = serde_json::to_string_pretty(&generate()).unwrap_or_default();
    text.push('\n');
    text
}
