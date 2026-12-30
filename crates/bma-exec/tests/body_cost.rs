//! What reading a body for the gate costs. A body is read decoded, so a call of a few kilobytes
//! can bring the largest one: whatever is in it, the reader keeps no list as long as the body.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_exec::mcp_body::{tool, tool_if_any};

/// `n` members, each with a key of its own.
fn members(n: usize) -> String {
    let all: Vec<String> = (0..n).map(|n| format!("\"k{n}\":{n}")).collect();
    all.join(",")
}

fn cause(read: Result<Option<String>, bma_broker::Refusal>) -> String {
    read.unwrap_err().cause.unwrap()
}

#[test]
fn a_message_has_at_most_1024_members_and_so_have_its_params() {
    let name = r#""method":"tools/call","params":{"name":"list"}"#;
    let params = r#""method":"tools/call","params":{"name":"list","#;
    let most = [
        format!("{{{},{name}}}", members(1022)),
        format!("{{{params}{}}}}}", members(1023)),
    ];
    let over = [
        format!("{{{},{name}}}", members(1023)),
        format!("{{{params}{}}}}}", members(1024)),
        // A key given twice is refused behind the limit too.
        format!("{{{},\"k0\":0,{name}}}", members(5000)),
    ];
    for read in [tool, tool_if_any] {
        for body in &most {
            assert_eq!(read("POST", body.as_bytes()).unwrap().unwrap(), "list");
        }
        for body in &over {
            assert_eq!(cause(read("POST", body.as_bytes())), "body_size");
        }
    }
    let twice = format!("{{{},\"k0\":0,{name}}}", members(9));
    assert_eq!(cause(tool("POST", twice.as_bytes())), "body_duplicate_key");
}

#[test]
fn an_ordinary_object_of_any_length_goes_through() {
    for body in [
        format!("{{{}}}", members(5000)),
        format!("{{{},\"k0\":0,\"method\":\"ping\"}}", members(5000)),
        format!("[{{{}}}]", members(5000)),
    ] {
        assert_eq!(tool_if_any("POST", body.as_bytes()).unwrap(), None);
    }
    let batch = format!("[1,{{{},\"method\":\"tools/call\"}}]", members(5000));
    assert_eq!(cause(tool_if_any("POST", batch.as_bytes())), "body_batch");
}

/// Each of these has an error at every other character. A reader that goes on after one, and looks
/// for its line from the start of the text, takes minutes for them.
#[test]
fn a_text_that_is_wrong_everywhere_is_read_in_one_pass() {
    let start = std::time::Instant::now();
    let pieces = ["-1", "[1-", "\"\\u", "\\", "\\\r", "*/", "\\ud800", "\0\\"];
    for piece in pieces {
        for opening in ["1", "{"] {
            let body = opening.to_owned() + &piece.repeat(4 * 1024 * 1024 / piece.len());
            let read = tool_if_any("POST", body.as_bytes()).unwrap();
            assert_eq!(read, None, "{opening}{piece}");
        }
    }
    let took = start.elapsed();
    assert!(took < std::time::Duration::from_secs(60), "{took:?}");
}

/// The peak of this process's memory is read from `/proc`, and started again before each body.
/// Memory a body before gave back may be used again unseen, so the longest list comes first.
#[cfg(target_os = "linux")]
#[test]
fn a_body_is_read_in_less_memory_than_it_takes_itself() {
    const SIZE: usize = 8 * 1024 * 1024;
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("VmHWM:"));
        let kib = line.unwrap().split_whitespace().nth(1).unwrap();
        kib.parse::<usize>().unwrap() * 1024
    };
    let mut over = Vec::new();
    for (start, piece, end) in [
        ("{", "\"\":0,", "\"\":0}"),
        ("[", "1,", "1]"),
        ("[{", "\"\":0,", "\"\":0}]"),
    ] {
        let body = [start, &piece.repeat(SIZE / piece.len()), end].concat();
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = peak();
        assert_eq!(tool_if_any("POST", body.as_bytes()).unwrap(), None);
        // The kernel sums a peak from counters of each processor, so the second may read a little lower.
        let cost = peak().saturating_sub(before);
        if cost > SIZE {
            over.push(format!("{start}{piece}: {} times", cost / SIZE));
        }
    }
    assert!(over.is_empty(), "the size of the body: {over:?}");
}
