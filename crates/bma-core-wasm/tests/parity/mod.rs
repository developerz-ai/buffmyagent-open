//! The table of `cases.json`, read the same way by the native executor's test
//! (`crates/bma-redteam/tests/browser_parity.rs`) and by the browser core's
//! (`tests/web_parity.rs`).

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::matcher::{Match, McpMatch};
use bma_approval::{GateRule, GateSet, Level, Tier};
use bma_vault::Injection;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

/// One row of the table.
pub struct Case {
    row: Value,
}

/// Every row.
pub fn cases() -> Vec<Case> {
    let file: Value = serde_json::from_str(include_str!("cases.json")).unwrap();
    let rows = file["cases"].as_array().unwrap().clone();
    assert!(rows.len() >= 25, "the table is cut short");
    rows.into_iter().map(|row| Case { row }).collect()
}

/// The gate set of both halves: the built-in one, and a rule on a tool with the word `delete`.
pub fn gates() -> GateSet {
    let mut set = GateSet::builtin();
    set.rules.push(GateRule {
        id: "mcp.delete".to_owned(),
        class: "destroy_data".to_owned(),
        matches: Match {
            mcp: Some(McpMatch {
                tool_word_any: Some(vec!["delete".to_owned()]),
                ..McpMatch::default()
            }),
            ..Match::default()
        },
        level: Level::Signed,
        tier: Tier::Low,
        quorum: 1,
    });
    set
}

/// RFC 7386.
fn merge(target: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = json!({});
    }
    let members = target.as_object_mut().unwrap();
    for (name, change) in patch {
        if change.is_null() {
            members.remove(name);
        } else {
            merge(members.entry(name.clone()).or_insert(Value::Null), change);
        }
    }
}

/// `body` as a client compresses it: by the same code on both sides, so both gates get the same
/// bytes.
fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

impl Case {
    /// What the row says.
    pub fn name(&self) -> &str {
        self.row["name"].as_str().unwrap()
    }

    /// The injection the value is sealed for, with a value of its shape.
    pub fn sealed(&self) -> (Injection, Vec<u8>) {
        let plain = ["canary", "parity", "0001"].join("-");
        match self.row["inject"].as_str() {
            None => (Injection::Bearer, plain.into_bytes()),
            Some("query") => (Injection::Query { name: "key".into() }, plain.into_bytes()),
            Some("oauth_access_token") => {
                let set = json!({
                    "access_token": plain, "refresh_token": "canary-refresh-0001",
                    "expires_at": 1_900_000_600u64, "scope": "", "token_type": "Bearer",
                });
                (Injection::OauthAccessToken, set.to_string().into_bytes())
            }
            Some(other) => panic!("no injection {other}"),
        }
    }

    /// The `content-encoding` the bound host answers with and the bytes its body starts with,
    /// when the row has an `answer`: an encoding nobody reads, or zstd as a browser that does not
    /// know it leaves it, from either kind of frame.
    pub fn answer(&self) -> Option<(&'static str, &'static [u8])> {
        match self.row.get("answer")?.as_str() {
            Some("unknown_encoding") => Some(("x-made-up", b"")),
            Some("zstd_frame") => Some(("zstd", b"\x28\xb5\x2f\xfd")),
            Some("zstd_skippable_frame") => Some(("zstd", b"\x5a\x2a\x4d\x18\0\0\0\0")),
            other => panic!("no answer {other:?}"),
        }
    }

    /// The row's change to `request`.
    pub fn edit(&self, request: &mut Value) {
        merge(request, &self.row["patch"]);
        if let Some(body) = self.row.get("body") {
            let sent = match self.row["encoded"].as_str() {
                None => body.to_string().into_bytes(),
                Some("gzip") => gzip(body.to_string().as_bytes()),
                Some(other) => panic!("no encoder for {other}"),
            };
            request["request"]["body_b64"] = Value::from(URL_SAFE_NO_PAD.encode(sent));
        }
    }

    /// Holds `result` (an `ExecResult`) and the number of requests the bound host got to the row.
    pub fn judge(&self, result: &Value, received: usize) {
        let name = self.name();
        assert_eq!(result["code"], self.row["code"], "{name}: {result}");
        let ran = self.row["code"].is_null();
        assert_eq!(result["status"] == "ok", ran, "{name}: {result}");
        let answered = ran || self.answer().is_some();
        assert_eq!(received, usize::from(answered), "{name}: {result}");
        let (cause, capability) = (&result["cause"], &result["meta"]["capability"]);
        assert_eq!(cause, &self.row["cause"], "{name}: {result}");
        assert_eq!(capability, &self.row["capability"], "{name}: {result}");
        if let Some(warnings) = self.row.get("warnings") {
            assert_eq!(&result["warnings"], warnings, "{name}: {result}");
        }
        for flag in self.row["flags"].as_array().into_iter().flatten() {
            let flags = result["flags"].as_array().unwrap();
            assert!(flags.contains(flag), "{name}: {result}");
        }
        assert!(!result.to_string().contains("canary-"), "{name}: {result}");
    }
}
