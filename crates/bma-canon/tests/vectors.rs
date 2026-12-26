//! Runs every case in `vectors/canonical-request.json`, the contract shared with the TypeScript
//! reference and the other implementations. Each refusal must name the reference's field and
//! reason exactly.
//!
//! `signatures` and `webauthn` are checked to exist here but run in `bma-approval` (slice
//! 105/05), which owns signature verification; this crate has no signature code.

#![cfg(test)]

use bma_canon::{
    CanonicalRequest, Fault, RemovedTable, SqlParam, SqlRemoves, SqlType, body_sha256,
    canonicalize, headers_sha256, mcp_body_sha256_of_text, parse_json_text, sql_body_sha256,
};
use bma_types::Code;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/canonical-request.json"
    );
    let text = std::fs::read_to_string(path).expect("the vectors file is copied into vectors/");
    serde_json::from_str(&text).expect("the vectors file is JSON")
}

fn group<'a>(file: &'a Value, name: &str) -> &'a [Value] {
    file[name].as_array().expect("every group is an array")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

fn sql_params(input: &Value) -> Result<Vec<SqlParam>, Fault> {
    group(input, "params")
        .iter()
        .enumerate()
        .map(|(index, param)| {
            Ok(SqlParam {
                t: SqlType::parse(text(param, "t"), index)?,
                v: param["v"].as_str().map(str::to_owned),
            })
        })
        .collect()
}

/// What the input says may go with the statement.
fn sql_removes(input: &Value) -> Option<SqlRemoves> {
    let removes = input.get("removes")?;
    let table = |one: &Value| RemovedTable {
        schema: text(one, "schema").to_owned(),
        table: text(one, "table").to_owned(),
        how: text(one, "how").to_owned(),
    };
    let tables = removes["tables"].as_array().into_iter().flatten();
    Some(SqlRemoves {
        tables: tables.map(table).collect(),
        unseen: removes["unseen"] == true,
    })
}

/// The digest of one input by kind, as 64 lowercase hex.
fn digest(kind: &str, input: &Value) -> Result<String, Fault> {
    let hex = match kind {
        "headers" => {
            let pairs: Vec<(&str, &str)> = group(input, "headers")
                .iter()
                .map(|pair| (pair[0].as_str().unwrap(), pair[1].as_str().unwrap()))
                .collect();
            headers_sha256(&pairs)?
        }
        "body" => body_sha256(text(input, "utf8").as_bytes()),
        "sql" => sql_body_sha256(
            text(input, "sql"),
            &sql_params(input)?,
            sql_removes(input).as_ref(),
        )?,
        "mcp" => mcp_body_sha256_of_text(text(input, "arguments_json"))?,
        other => panic!("unknown digest kind {other}"),
    };
    Ok(hex.into_string())
}

#[test]
fn every_request_vector_has_its_canonical_text_and_hash() {
    let file = vectors();
    let mut checked = 0;
    for vector in group(&file, "requests") {
        let name = text(vector, "name");
        let json = serde_json::to_string(&vector["request"]).unwrap();
        let request = CanonicalRequest::from_json_text(&json)
            .unwrap_or_else(|fault| panic!("{name} refused: {fault}"));
        assert_eq!(
            request.canonical_text().unwrap(),
            text(vector, "canonical"),
            "{name}"
        );
        assert_eq!(
            request.hash().unwrap().to_hex(),
            text(vector, "sha256"),
            "{name}"
        );
        // Reading the canonical text itself gives the same request back.
        let again = CanonicalRequest::from_json_text(text(vector, "canonical")).unwrap();
        assert_eq!(again, request, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 24);
}

#[test]
fn every_digest_vector_matches() {
    let file = vectors();
    let mut checked = 0;
    for vector in group(&file, "digests") {
        let name = text(vector, "name");
        let found = digest(text(vector, "kind"), &vector["input"])
            .unwrap_or_else(|fault| panic!("{name} refused: {fault}"));
        assert_eq!(found, text(vector, "sha256"), "{name}");
        checked += 1;
    }
    assert_eq!(checked, 56);
}

#[test]
fn every_number_vector_is_written_the_ecmascript_way() {
    let file = vectors();
    let mut checked = 0;
    for vector in group(&file, "jcs_numbers") {
        let source = text(vector, "source");
        let parsed = parse_json_text(source, "value").unwrap();
        assert_eq!(
            canonicalize(&parsed, "value").unwrap(),
            text(vector, "output"),
            "{source}"
        );
        checked += 1;
    }
    assert_eq!(checked, 14);
}

#[test]
fn every_reject_vector_is_refused_with_the_reference_field_and_reason() {
    let file = vectors();
    let (mut requests, mut digests) = (0, 0);
    for vector in group(&file, "rejects") {
        let name = text(vector, "name");
        let refused = if vector.get("request").is_some() {
            requests += 1;
            let json = serde_json::to_string(&vector["request"]).unwrap();
            CanonicalRequest::from_json_text(&json).map(|_| ())
        } else {
            digests += 1;
            let input = &vector["digest"];
            digest(text(input, "kind"), &input["input"]).map(|_| ())
        };
        let fault = refused.expect_err(name);
        assert_eq!(fault.code(), Code::CanonicalInvalid, "{name}");
        assert_eq!(fault.field(), text(vector, "field"), "{name}");
        assert_eq!(fault.reason(), text(vector, "reason"), "{name}");
    }
    assert_eq!((requests, digests), (51, 36));
}

#[test]
fn signature_groups_exist_and_are_left_to_bma_approval() {
    let file = vectors();
    assert_eq!(file["schema"], 1);
    // Run by 105/05 (bma-approval), which owns signature and WebAuthn verification.
    assert!(!group(&file, "signatures").is_empty());
    assert!(!group(&file, "webauthn").is_empty());
}
