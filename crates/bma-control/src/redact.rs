//! What a log line may hold, applied twice: by the layer as a line is written ([`crate::log`])
//! and by `report` as the line is read back ([`line`]).
//!
//! | Rule | Why |
//! |---|---|
//! | A field named like a credential is dropped: `bma_broker::is_dropped` (`SafeFields`) plus the names below | whoever logs it, this crate or a dependency |
//! | A field named like a body (`body`, `payload`, `content`, `header`, `sql`, `statement`, `summary`, `param`, `plain`, `value`) is dropped | bodies are never passed to the logger; `sqlx` names its SQL text `db.statement` and `summary` |
//! | A value longer than [`MAX_VALUE`] bytes is replaced by its length | ids, codes, hosts, counts and durations are short; a long value is content |
//! | A line longer than [`MAX_LINE`] keeps only its time, level, target and the count of fields | one line never floods the file |

use serde_json::{Map, Value};

/// The longest value written. Longer ones are replaced by `"[dropped: <n> bytes]"`.
pub const MAX_VALUE: usize = 256;

/// The longest line written.
pub const MAX_LINE: usize = 16 * 1024;

/// Names dropped on top of `SafeFields`' list, by substring, case-insensitive.
const ALSO_DROPPED: &[&str] = &[
    "key",
    "credential",
    "bearer",
    "session",
    "passphrase",
    "jwt",
    "signature",
    "body",
    "payload",
    "content",
    "header",
    "sql",
    "statement",
    "summary",
    "param",
    "plain",
    "value",
];

/// True when a field of this name is never written.
#[must_use]
pub fn is_dropped(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    bma_broker::is_dropped(&lower) || ALSO_DROPPED.iter().any(|word| lower.contains(word))
}

/// What a string value becomes: itself when short, else its length only.
#[must_use]
pub fn value(text: &str) -> Value {
    if text.len() <= MAX_VALUE {
        Value::String(text.to_owned())
    } else {
        Value::String(dropped(text.len()))
    }
}

/// The placeholder of a value of `len` bytes.
#[must_use]
pub fn dropped(len: usize) -> String {
    format!("[dropped: {len} bytes]")
}

/// Applies the rules to one object, recursively: names, then values.
pub fn object(map: &mut Map<String, Value>) {
    map.retain(|name, _| !is_dropped(name));
    for (_, entry) in map.iter_mut() {
        match entry {
            Value::String(text) if text.len() > MAX_VALUE => {
                *entry = Value::String(dropped(text.len()))
            }
            Value::Object(inner) => object(inner),
            // A list is content: logged values are scalars.
            Value::Array(items) => {
                *entry = Value::String(format!("[dropped: {} items]", items.len()))
            }
            _ => {}
        }
    }
}

/// One line read back from a log file, under the same rules. `None` for a line that is not a
/// JSON object (it was not written by the layer, so nothing in it is kept).
#[must_use]
pub fn line(text: &str) -> Option<String> {
    let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(text) else {
        return None;
    };
    object(&mut map);
    let out = Value::Object(map).to_string();
    (out.len() <= MAX_LINE).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_and_body_names_are_dropped_and_ids_kept() {
        for name in [
            "token",
            "api_key",
            "Authorization",
            "db_password",
            "cookie",
            "query",
            "body",
            "request_body",
            "headers",
            "sql",
            "params",
            "session_id",
            "x_signature",
        ] {
            assert!(is_dropped(name), "{name}");
        }
        for name in [
            "org", "run", "code", "host", "count", "ms", "message", "stopped",
        ] {
            assert!(!is_dropped(name), "{name}");
        }
    }

    #[test]
    fn a_read_back_line_is_filtered_again() {
        let long = "x".repeat(MAX_VALUE + 1);
        let text = format!(
            r#"{{"level":"INFO","fields":{{"token":"t","host":"api.example.com","note":"{long}","list":[1,2]}}}}"#
        );
        let out = line(&text).unwrap();
        assert!(!out.contains("\"token\""));
        assert!(out.contains("api.example.com"));
        assert!(out.contains("[dropped: 257 bytes]"));
        assert!(out.contains("[dropped: 2 items]"));
        assert_eq!(line("not json"), None);
        assert_eq!(line("[1]"), None);
    }
}
