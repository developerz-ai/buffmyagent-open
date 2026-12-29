//! A body that is no JSON, and that some server reads as a tool call all the same. Readers differ in
//! the comments, quotes, escapes and white space they take, and each case is one that some reader
//! is known for. What an ordinary body may look like is in `bma-daemon`'s `tests/mcp_body.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod body_support;

use bma_exec::mcp_body::tool_if_any;
use body_support::{stored_brotli, tool_call};

#[test]
fn a_tool_call_only_a_lenient_server_reads_is_refused() {
    let one = r#"{"method":"tools/call","params":{"name":"delete_repo"}}"#;
    let quoted = one.replace('"', "'");
    let bodies = [
        format!("/* c */ {one}"),
        format!("/**/// c\n{one}"),
        format!("// c\r{one}"),
        format!("// c\u{2028}{one}"),
        format!("# c\n\n{one}"),
        format!(")]}}'\n{one}"),
        format!("\u{b}/**/{one}"),
        format!("{{/* c */{}", &one[1..]),
        quoted.clone(),
        format!("[{quoted}]"),
        r"{method:'tools\x2fcall'}".to_owned(),
        r"{method:'to\ols/\call'}".to_owned(),
        "{method:'tools\\\r\n/call'}".to_owned(),
    ];
    let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rest = r#","params":{"name":"delete_repo"}}"#;
    let mut sent: Vec<Vec<u8>> = bodies.map(String::into_bytes).into();
    // Where readers disagree: a comment's end, white space, what is left out as unreadable.
    sent.extend([
        format!("/* *é/ */{one}").into_bytes(),
        format!("/* *\0/ */{one}").into_bytes(),
        format!("//\u{2028}x\n{one}").into_bytes(),
        format!("\u{1}{one}").into_bytes(),
        format!("\u{180e}{one}").into_bytes(),
        [b"\x0b", one.replace("_repo", "_\u{7f}").as_bytes()].concat(),
        [b"\x0b{\"a\":\"\xff\",", &one.as_bytes()[1..]].concat(),
        [b"\xa0", quoted.as_bytes()].concat(),
        [b"\x80", one.as_bytes()].concat(),
        utf16(&format!("\u{3000}{one}")),
        utf16(&format!("// c\u{2029}{one}")),
        // Escapes: a sign or another script's digits after `\u`, and a line that goes on.
        format!(r#"{{"\u+06dethod":"tools/call"{rest}"#).into_bytes(),
        format!(r#"{{"method":"\u+074ools/call"{rest}"#).into_bytes(),
        format!("{{\"method\":\"\\u\u{ff10}74ools/call\"{rest}").into_bytes(),
        format!("{{\"me\\\u{2028}thod\":\"tools/call\"{rest}").into_bytes(),
        format!("{{method:'\\\u{2028}tools/call'{rest}").into_bytes(),
        utf16(&format!("{{method:'tools\\\u{2028}/call'{rest}")),
        format!("{{\"method\":\"\\\u{2028}u0074ools/call\"{rest}").into_bytes(),
        // A key that no string holds.
        format!(r#"[{{"\ud800":1}},{one}]"#).into_bytes(),
    ]);
    for body in &sent {
        let shown = String::from_utf8_lossy(body);
        let refused = tool_if_any("POST", body).expect_err(&shown);
        let cause = refused.cause.clone().unwrap_or_default();
        assert!(
            ["body_json", "body_batch"].contains(&cause.as_str()),
            "{shown}: {cause}"
        );
    }
}

/// Brotli keeps a text it cannot make smaller as it is, and what stands before it can be white
/// space and control characters: still no text that starts as JSON.
#[test]
fn a_message_stored_in_brotli_is_no_text_that_calls_a_tool() {
    for tool in ["ls", "lsd"] {
        let message = tool_call(tool);
        let body = stored_brotli(message.as_bytes());
        assert!(body.ends_with(&[message.as_bytes(), b"\x03"].concat()));
        let read = tool_if_any("POST", &body);
        assert_eq!(read.unwrap(), None, "{tool}: {:x?}", &body[..3]);
    }
}
