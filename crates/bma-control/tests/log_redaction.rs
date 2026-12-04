//! A canary secret (a sealed SQL password the executor opens) and a canary body (in SQL text, a
//! chunk body, a kill reason) go through 50 mixed calls on a real enrolment, with the file layer
//! recording every event at `TRACE` from every crate. Neither canary is in any log file, in any
//! encoding, nor in the `report` archive. Lines that must be there are (a positive control).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use bma_capability::Cancel;
use bma_control::FileLogs;
use bma_daemon::dispatch::handle;
use bma_vault::hpke::Decapsulator;
use serde_json::{Value, json};
use support::exec::{CONNECTION, sql_exec, sql_login, writers};
use support::{ORG_A, World, frame};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;

fn random_word(prefix: &str) -> String {
    use std::hash::BuildHasher;
    let n = std::collections::hash_map::RandomState::new().hash_one(std::time::Instant::now());
    format!("{prefix}{n:016x}")
}

/// Every encoding a canary could be logged in.
fn encodings(canary: &str) -> Vec<String> {
    let b = canary.as_bytes();
    vec![
        canary.to_owned(),
        base64::engine::general_purpose::STANDARD.encode(b),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b),
        b.iter().map(|x| format!("{x:02x}")).collect(),
        format!("{b:?}"),
    ]
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let meta = std::fs::symlink_metadata(entry.path()).unwrap();
        if meta.is_dir() {
            files_under(&entry.path(), out);
        } else {
            out.push(entry.path());
        }
    }
}

async fn calls(ctx: &Arc<bma_daemon::EnrolmentCtx>, item: &Value, body: &str) -> usize {
    let send = |t: &str, b: Value| handle(ctx, frame(t, b), Cancel::never());
    let read = format!("SELECT '{body}' AS note");
    let wipe = format!("DELETE FROM notes WHERE note = '{body}'");
    let mut n = 0;
    for _ in 0..10 {
        // Not marked local: refused at the private address, after the item opened.
        send("exec", sql_exec(ORG_A, item.clone(), 1, &read, false)).await;
        send("exec", sql_exec(ORG_A, item.clone(), 1, &wipe, true)).await;
        n += 2;
    }
    // The person's mark, sealed with the enrolment's key through the daemon's trust files.
    let id = CONNECTION.parse().unwrap();
    bma_egress::local::add(&ctx.dirs.enrolment, id, &["127.0.0.1".to_owned()]).unwrap();
    for _ in 0..10 {
        // Marked local: the password is opened and the dial to a closed port fails.
        send("exec", sql_exec(ORG_A, item.clone(), 1, &read, false)).await;
        n += 1;
    }
    for k in 0..5 {
        send("ping", json!({})).await;
        send(
            "kill",
            json!({ "runs": [format!("run-{k}")], "reason": body, "by": "person-1" }),
        )
        .await;
        send("chunk", json!({ "xfer": body, "seq": 0, "data": body })).await;
        send("secret.evict", json!({ "item_ids": [support::exec::ITEM] })).await;
        n += 4;
    }
    n
}

#[tokio::test]
async fn neither_canary_is_in_any_log_file_or_the_report() {
    let world = World::new();
    let material = world.seed("acme", ORG_A, Vec::new(), Some(&writers()));
    let vault = *material.keys().unwrap().vault.public_key();
    let state = world.layout.state_dir.clone();
    let layer = FileLogs::new(&state);
    let flush = layer.flusher();
    let layer = layer.with_filter(LevelFilter::TRACE);
    let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

    let secret = random_word("pw-canary-");
    let body = random_word("body-canary-");
    let ctx = world.open("acme");
    let item = sql_login(ORG_A, &vault, 1, "app", "app", &secret);
    assert_eq!(calls(&ctx, &item, &body).await, 50);
    // What a careless line elsewhere might add, inside a request's span.
    let big = format!("{body} {}", "x".repeat(1024 * 1024));
    let span = tracing::info_span!("request", org = "acme");
    span.in_scope(|| {
        tracing::trace!(
            token = %secret, api_key = %secret, db_password = %secret, cookie = %secret,
            body = %body, request_body = %body, headers = %body, statement = %body,
            note = %big, host = "db.example.com", count = 3_u64, "probe"
        );
    });

    assert!(flush.flush(std::time::Duration::from_secs(120)));
    let mut files = Vec::new();
    files_under(&state, &mut files);
    let logs: Vec<&PathBuf> = files
        .iter()
        .filter(|p| p.components().any(|c| c.as_os_str() == "logs"))
        .collect();
    assert!(!logs.is_empty(), "nothing was logged");
    let mut all = String::new();
    for path in &logs {
        all.push_str(&std::fs::read_to_string(path).unwrap());
    }
    for canary in [&secret, &body] {
        for encoded in encodings(canary) {
            assert!(!all.contains(&encoded), "a canary is in a log file");
        }
    }
    // The positive control: the lines are there, attributed to the enrolment, filtered.
    let mine = std::fs::read_to_string(state.join("acme/logs/helper.log")).unwrap();
    assert!(
        mine.lines()
            .all(|line| serde_json::from_str::<Value>(line).is_ok())
    );
    assert!(
        mine.contains(r#""msg":"kill""#),
        "the kill's line is missing"
    );
    assert!(
        mine.contains("[dropped: "),
        "the long field was not replaced"
    );
    assert!(mine.contains("db.example.com"));
    assert!(!mine.contains(r#""token""#) && !mine.contains(r#""api_key""#));

    let doctor = vec!["ok    acme not paused".to_owned()];
    let report = bma_control::report::build(&state, &["acme".to_owned()], &doctor, 1).unwrap();
    let archive = std::fs::read(&report.path).unwrap();
    let text = String::from_utf8_lossy(&archive);
    for canary in [&secret, &body] {
        for encoded in encodings(canary) {
            assert!(!text.contains(&encoded), "a canary is in the report");
        }
    }
    assert!(
        report
            .entries
            .iter()
            .any(|(name, lines)| name == "logs/acme/helper.log" && *lines > 0)
    );
    assert!(text.contains(r#""msg":"kill""#));
    drop(_guard);
}
