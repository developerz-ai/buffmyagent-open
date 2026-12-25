//! A JSON object stays an object, whatever its keys are called. Two features of `serde_json`
//! (`raw_value`, `arbitrary_precision`) give a key of their own a meaning in every text that is
//! read into a `Value`, and a feature is on for a whole build as soon as one dependency asks for
//! it. So the tests of each program run this in that program's own build, and
//! `workspace_policy.rs` keeps the features out of our manifests.

use serde_json::Value;

/// The keys those features read.
const KEYS: [&str; 2] = [
    "$serde_json::private::RawValue",
    "$serde_json::private::Number",
];

/// Reads objects with each key, alone, beside another and inside other values, and holds every
/// one of them to the text it was read from.
pub fn stay_objects() {
    for key in KEYS {
        for value in [r#""1""#, r#""\"x\"""#, r#""{\"a\":1}""#, "true", "null"] {
            for text in [
                format!(r#"{{"{key}":{value}}}"#),
                format!(r#"{{"{key}":{value},"a":1}}"#),
                format!(r#"{{"a":[{{"{key}":{value}}}]}}"#),
            ] {
                let read: Value = serde_json::from_str(&text).expect("an object is read");
                assert_eq!(read.to_string(), text);
                let again: Value = serde_json::from_value(read.clone()).expect("and read again");
                assert_eq!(again, read, "{text}");
                let written = serde_json::to_value(&read).expect("and written");
                assert_eq!(written, read, "{text}");
            }
        }
    }
}
