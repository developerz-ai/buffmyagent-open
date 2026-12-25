//! The strict JSON reader: every refusal names the offset in UTF-16 units, as the reference.

#![cfg(test)]

use bma_canon::{CanonicalRequest, Json, MAX_DEPTH, parse_json_text};

fn refusal(text: &str) -> (String, String) {
    let fault = parse_json_text(text, "arguments").unwrap_err();
    (fault.field().to_owned(), fault.reason().to_owned())
}

#[test]
fn syntax_refusals_carry_the_reference_offsets() {
    let cases = [
        (r#"{"a":1,"a":2}"#, "duplicate key at offset 10"),
        ("{} {}", "text after the JSON value at offset 3"),
        (r#""abc"#, "unterminated string at offset 4"),
        (r#""\q""#, "bad escape at offset 3"),
        (r#""\u12""#, "bad escape at offset 3"),
        (
            "\"a\u{1}\"",
            "raw control character in a string at offset 3",
        ),
        ("01", "text after the JSON value at offset 1"),
        ("1.", "text after the JSON value at offset 1"),
        ("-", "not a JSON value at offset 0"),
        ("[1 2]", "expected , or ] at offset 3"),
        (r#"{"a" 1}"#, "expected : at offset 5"),
        ("{1:2}", "expected a member name at offset 1"),
        (r#"{"a":1 "b":2}"#, "expected , or } at offset 7"),
        // Offsets count UTF-16 units: the emoji is two.
        ("[\"\u{1f600}\" x]", "expected , or ] at offset 6"),
    ];
    for (text, reason) in cases {
        assert_eq!(
            refusal(text),
            ("arguments".to_owned(), reason.to_owned()),
            "{text}"
        );
    }
}

#[test]
fn lone_surrogates_are_refused_where_the_serializer_meets_them() {
    assert_eq!(refusal(r#"{"text":"\ud83d"}"#).0, "arguments.text");
    assert_eq!(refusal(r#"{"\ude00":1}"#).0, "arguments");
    assert_eq!(refusal(r#"[1,["\udc00"]]"#).0, "arguments[1][0]");
    // Members are met in sorted key order, not document order.
    assert_eq!(
        refusal(r#"{"z":"\ud800","a":{"y":"\udc00"}}"#).0,
        "arguments.a.y"
    );
    assert_eq!(refusal(r#"{"t":"\ud83d"}"#).1, "lone surrogate");
}

#[test]
fn values_read_as_ecmascript_reads_them() {
    let parsed = parse_json_text(r#"{"a":[true,null,-0,"😀\/"],"b":1E2}"#, "v").unwrap();
    let expected = Json::Object(vec![
        (
            "a".to_owned(),
            Json::Array(vec![
                Json::Bool(true),
                Json::Null,
                Json::Number(-0.0),
                Json::String("\u{1f600}/".to_owned()),
            ]),
        ),
        ("b".to_owned(), Json::Number(100.0)),
    ]);
    assert_eq!(parsed, expected);
}

#[test]
fn nesting_past_the_limit_is_refused_not_a_stack_overflow() {
    let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
    assert!(parse_json_text(&nested(MAX_DEPTH), "v").is_ok());
    // One more, with nothing in it.
    assert!(parse_json_text(&nested(MAX_DEPTH + 1), "v").is_err());
    let deep = "[".repeat(100_000);
    let fault = parse_json_text(&deep, "v").unwrap_err();
    assert_eq!(
        fault.reason(),
        format!("JSON nesting too deep at offset {}", MAX_DEPTH + 1)
    );
}

#[test]
fn a_request_text_with_a_duplicate_key_is_refused() {
    let text = r#"{"v":1,"v":1}"#;
    let fault = CanonicalRequest::from_json_text(text).unwrap_err();
    assert_eq!(
        (fault.field(), fault.reason()),
        ("request", "duplicate key at offset 10")
    );
    assert_eq!(fault.to_string(), "request: duplicate key at offset 10");
}
