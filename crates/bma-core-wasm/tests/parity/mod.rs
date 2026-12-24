//! The table of `cases.json`, read the same way by the native executor's test
//! (`crates/bma-redteam/tests/browser_parity.rs`) and by the browser core's
//! (`tests/web_parity.rs`).

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_approval::matcher::{Match, McpMatch};
use bma_approval::{GateRule, GateSet, Level, Tier};
use bma_vault::Injection;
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

    /// True when the bound host answers in an encoding nobody reads.
    pub fn unknown_encoding(&self) -> bool {
        self.row["answer"] == "unknown_encoding"
    }

    /// The row's change to `request`.
    pub fn edit(&self, request: &mut Value) {
        merge(request, &self.row["patch"]);
        if let Some(body) = self.row.get("body") {
            let sent = URL_SAFE_NO_PAD.encode(body.to_string());
            request["request"]["body_b64"] = Value::from(sent);
        }
    }

    /// Holds `result` (an `ExecResult`) and the number of requests the bound host got to the row.
    pub fn judge(&self, result: &Value, received: usize) {
        let name = self.name();
        assert_eq!(result["code"], self.row["code"], "{name}: {result}");
        let ran = self.row["code"].is_null();
        assert_eq!(result["status"] == "ok", ran, "{name}: {result}");
        let answered = ran || self.unknown_encoding();
        assert_eq!(received, usize::from(answered), "{name}: {result}");
        if let Some(cause) = self.row.get("cause") {
            assert_eq!(&result["cause"], cause, "{name}: {result}");
        }
        if let Some(row) = self.row.get("capability") {
            assert_eq!(&result["meta"]["capability"], row, "{name}: {result}");
        }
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
