//! Output: redacted before it leaves (a secret split across two writes too), long lines cut,
//! binary bytes kept as bytes, the cap with its marker and `log_capped`, and back-pressure.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_broker::{Needles, SecretBytes};
use bma_proc::output::CAPPED_MARKER;
use bma_proc::{Lines, Output, OutputLimits, Stream};
use support::{Cleanup, in_session, scratch, sh, spawner, until};

async fn collect(mut lines: Lines) -> (Vec<Output>, u64) {
    let mut out = Vec::new();
    while let Some(item) = lines.next().await {
        out.push(item);
    }
    (out, lines.bytes())
}

fn joined(items: &[Output], stream: Stream) -> Vec<u8> {
    let mut all = Vec::new();
    for item in items {
        if let Output::Line {
            stream: s,
            bytes,
            cut,
        } = item
            && *s == stream
        {
            all.extend_from_slice(bytes);
            if !cut {
                all.push(b'\n');
            }
        }
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_split_across_two_writes_is_still_redacted() {
    let dir = scratch();
    // Built at run time: nothing key-shaped in the source.
    let secret = format!("{}-{}", "split", "a1b2c3d4e5f6g7h8");
    let (left, right) = secret.split_at(9);
    let script = format!(
        "printf 'before {left}'; sleep 0.3; printf '{right} after\\n'; printf '{secret}\\n' >&2"
    );
    let mut spec = sh(dir.path(), "w", &script);
    let value = SecretBytes::new(secret.clone().into_bytes());
    spec.redact = Needles::build(&[&value], &[]).unwrap().0;
    let child = spawner().spawn("redact", spec).unwrap();
    let (items, _) = collect(child.lines().unwrap()).await;
    let stdout = joined(&items, Stream::Stdout);
    let stderr = joined(&items, Stream::Stderr);
    assert_eq!(stdout, b"before [redacted] after\n");
    assert_eq!(stderr, b"[redacted]\n");
    child.wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ten_mib_line_and_binary_garbage_arrive_cut_and_counted() {
    let dir = scratch();
    let script =
        "head -c 10485760 /dev/zero | tr '\\0' 'a'; printf '\\000\\377\\376\\n'; printf 'tail\\n'";
    let child = spawner()
        .spawn("long", sh(dir.path(), "w", script))
        .unwrap();
    let (items, bytes) = collect(child.lines().unwrap()).await;
    assert_eq!(bytes, 10 * 1024 * 1024 + 4 + 5);
    let max = OutputLimits::default().line_max;
    assert!(items.iter().all(|item| match item {
        Output::Line { bytes, .. } => bytes.len() <= max,
        Output::LogCapped { .. } => false,
    }));
    let all = joined(&items, Stream::Stdout);
    assert_eq!(all.len(), 10 * 1024 * 1024 + 4 + 5);
    assert!(all.ends_with(b"\0\xff\xfe\ntail\n"));
    child.wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn past_the_cap_one_marker_and_one_event_and_the_run_still_ends() {
    let dir = scratch();
    let cap = 1024 * 1024;
    let script =
        "head -c 4194304 /dev/zero | tr '\\0' 'b'; echo; head -c 100000 /dev/zero >&2; echo done";
    let child = spawner()
        .with_output(OutputLimits {
            cap,
            line_max: 64 * 1024,
        })
        .spawn("capped", sh(dir.path(), "w", script))
        .unwrap();
    let (items, bytes) = collect(child.lines().unwrap()).await;
    let exit = child.wait().await;
    assert_eq!(exit.code, Some(0), "the run was not blocked by the cap");
    assert!(bytes > cap);
    let kept: usize = items
        .iter()
        .map(|item| match item {
            Output::Line { bytes, .. } if bytes.as_ref() != CAPPED_MARKER => bytes.len(),
            _ => 0,
        })
        .sum();
    assert!(kept as u64 <= cap);
    let markers = items
        .iter()
        .filter(
            |item| matches!(item, Output::Line { bytes, .. } if bytes.as_ref() == CAPPED_MARKER),
        )
        .count();
    let events: Vec<_> = items
        .iter()
        .filter(|item| matches!(item, Output::LogCapped { .. }))
        .collect();
    assert_eq!(markers, 1);
    assert_eq!(events, [&Output::LogCapped { bytes: cap }]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_does_not_read_holds_the_run_back() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let file = dir.path().join("progress");
    let script = format!(
        "i=0; while [ $i -lt 100000 ]; do echo line-$i; i=$((i+1)); done; echo finished > {}",
        file.display()
    );
    let child = spawner()
        .spawn("slow", sh(dir.path(), "w", &script))
        .unwrap();
    cleanup.session(child.pid());
    let lines = child.lines().unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !file.exists(),
        "the run wrote everything with nobody reading"
    );
    assert!(lines.bytes() < 1_000_000, "{}", lines.bytes());
    // Dropping the reader lets the run drain and end.
    drop(lines);
    assert!(until(Duration::from_secs(10), || file.exists()).await);
    child.wait().await;
    assert!(in_session(child.pid()).is_empty());
}

/// A request/reply protocol on stdio: a complete line leaves at once, even while a secret is
/// being scrubbed and the run writes nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn a_complete_line_is_not_held_back_waiting_for_more_output() {
    let dir = scratch();
    let secret = format!("{}-{}", "reply", "q1w2e3r4t5y6u7i8o9p0");
    let mut spec = sh(dir.path(), "w", "printf 'ping\\n'; exec sleep 600");
    let value = SecretBytes::new(secret.into_bytes());
    spec.redact = Needles::build(&[&value], &[]).unwrap().0;
    let child = spawner().spawn("reply", spec).unwrap();
    let mut lines = child.lines().unwrap();
    let first = tokio::time::timeout(Duration::from_secs(10), lines.next())
        .await
        .expect("the line was held back")
        .unwrap();
    let Output::Line { bytes, cut, .. } = first else {
        panic!("a line expected: {first:?}");
    };
    assert_eq!((&bytes[..], cut), (&b"ping"[..], false));
    // Waited for: a drop kills on a thread of its own, which this process would not outlive.
    assert_eq!(child.stop(bma_proc::StopMode::Kill).await.survivors, 0);
}

/// A multi-line secret printed a line at a time is still scrubbed whole: the hold spans newlines.
#[tokio::test(flavor = "multi_thread")]
async fn a_multi_line_secret_split_at_its_newline_is_still_redacted() {
    let dir = scratch();
    let (top, bottom) = ("first-half-zx81", "second-half-qa52");
    let script = format!("printf '{top}\\n'; sleep 0.3; printf '{bottom}\\n'");
    let mut spec = sh(dir.path(), "w", &script);
    let value = SecretBytes::new(format!("{top}\n{bottom}").into_bytes());
    spec.redact = Needles::build(&[&value], &[]).unwrap().0;
    let child = spawner().spawn("pem", spec).unwrap();
    let (items, _) = collect(child.lines().unwrap()).await;
    assert_eq!(joined(&items, Stream::Stdout), b"[redacted]\n");
    child.wait().await;
}

/// The pipes end only when every process holding them is gone (the trampoline holds none), and
/// a kill of the run unblocks a reader.
#[tokio::test(flavor = "multi_thread")]
async fn the_output_ends_with_its_last_holder_and_a_kill_unblocks_the_reader() {
    let dir = scratch();
    let mut cleanup = Cleanup::default();
    let child = spawner()
        .spawn(
            "holder",
            sh(dir.path(), "w", "echo first; sleep 600 & exit 0"),
        )
        .unwrap();
    cleanup.session(child.pid());
    let mut lines = child.lines().unwrap();
    let first = lines.next().await.unwrap();
    assert!(matches!(first, Output::Line { ref bytes, .. } if bytes.as_ref() == b"first"));
    assert!(until(Duration::from_secs(5), || !child.program_running()).await);
    let pending = tokio::time::timeout(Duration::from_millis(300), lines.next()).await;
    assert!(pending.is_err(), "the sleeper still holds the pipe");
    assert_eq!(child.stop(bma_proc::StopMode::Kill).await.survivors, 0);
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while lines.next().await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "the kill unblocked the reader");

    // Nothing left behind: the output ends as the program does.
    let child = spawner()
        .spawn("plain", sh(dir.path(), "x", "echo only"))
        .unwrap();
    cleanup.session(child.pid());
    let lines = child.lines().unwrap();
    let all = tokio::time::timeout(Duration::from_secs(5), collect(lines)).await;
    assert!(all.is_ok());
}
