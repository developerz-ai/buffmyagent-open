//! The log files under attack: a credential-named field, a 1 MiB value, rotation under
//! concurrent writers, a link planted where the log file goes, a `report` when a log file is a
//! link to a secret file, and `logs --follow` across a rotation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use bma_control::FileLogs;
use bma_control::log_file::{FILE, Limits, Rotating, logs_dir, rotation};
use serde_json::Value;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;

fn state_with(slug: &str) -> tempfile::TempDir {
    let dir = support::scratch();
    std::fs::create_dir_all(dir.path().join(slug)).unwrap();
    dir
}

fn lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn credential_named_fields_drop_and_a_mebibyte_value_is_replaced_by_its_length() {
    let dir = state_with("acme");
    let layer = FileLogs::new(dir.path());
    let flush = layer.flusher();
    let subscriber = tracing_subscriber::registry().with(layer.with_filter(LevelFilter::TRACE));
    let big = "s".repeat(1024 * 1024);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(org = "acme", Authorization = "Bearer abc", x_api_key = "k", refresh_token = "t",
            client_secret = "s", value = %big, host = "api.example.com", status = 200_u64, "call");
        // An unknown org, or one shaped to climb out: the daemon's own file, never a new path.
        tracing::info!(org = "../acme", "climb");
        tracing::info!(org = "nobody", "stranger");
    });
    assert!(flush.flush(std::time::Duration::from_secs(120)));
    let mine = lines(&logs_dir(dir.path(), Some("acme")).join(FILE));
    assert_eq!(mine.len(), 1);
    let fields = mine[0]["fields"].as_object().unwrap();
    let names: Vec<&str> = fields.keys().map(String::as_str).collect();
    assert_eq!(names, ["host", "status"], "only the safe fields stay");
    let daemon = lines(&logs_dir(dir.path(), None).join(FILE));
    assert_eq!(daemon.len(), 2);
    assert!(!dir.path().join("nobody").exists());
    // `value` is a body name; a long value under an innocent name is replaced too.
    let layer = FileLogs::new(dir.path());
    let flush = layer.flusher();
    let subscriber = tracing_subscriber::registry().with(layer.with_filter(LevelFilter::TRACE));
    tracing::subscriber::with_default(
        subscriber,
        || tracing::info!(org = "acme", note = %big, "long"),
    );
    assert!(flush.flush(std::time::Duration::from_secs(120)));
    let mine = lines(&logs_dir(dir.path(), Some("acme")).join(FILE));
    assert_eq!(mine[1]["fields"]["note"], "[dropped: 1048576 bytes]");
    let meta = std::fs::metadata(logs_dir(dir.path(), Some("acme")).join(FILE)).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let dir_meta = std::fs::metadata(logs_dir(dir.path(), Some("acme"))).unwrap();
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
}

#[test]
fn rotation_under_concurrent_writers_keeps_the_cap_and_whole_lines() {
    let dir = state_with("acme");
    let limits = Limits {
        file_bytes: 4096,
        files: 3,
    };
    let layer = FileLogs::new(dir.path()).with_limits(limits);
    let flush = layer.flusher();
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let dispatch = dispatch.clone();
            std::thread::spawn(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    for n in 0..500_u64 {
                        tracing::info!(org = "acme", thread = t, n, "line");
                    }
                });
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(flush.flush(std::time::Duration::from_secs(120)));
    let logs = logs_dir(dir.path(), Some("acme"));
    let present: Vec<_> = std::fs::read_dir(&logs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    assert!(present.len() <= 3, "{present:?}");
    for path in rotation(&logs, limits) {
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= 4096, "{} is {size} bytes", path.display());
        for line in lines(&path) {
            assert_eq!(line["msg"], "line");
        }
    }
}

#[test]
fn a_link_where_the_log_file_goes_is_never_written_through() {
    let dir = state_with("acme");
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, b"untouched").unwrap();
    let logs = logs_dir(dir.path(), Some("acme"));
    std::fs::create_dir(&logs).unwrap();
    std::os::unix::fs::symlink(&target, logs.join(FILE)).unwrap();
    let mut file = Rotating::new(logs.clone(), Limits::default());
    assert!(file.write_line(b"{}\n").is_err());
    // The logs directory itself swapped for a link: refused as well.
    let other = state_with("bravo");
    std::os::unix::fs::symlink(dir.path(), logs_dir(other.path(), Some("bravo"))).unwrap();
    let mut file = Rotating::new(logs_dir(other.path(), Some("bravo")), Limits::default());
    assert!(file.write_line(b"{}\n").is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
}

#[test]
fn a_report_never_follows_a_log_file_linked_to_a_secret() {
    let dir = state_with("acme");
    let secret = dir.path().join("keys.bin");
    std::fs::write(&secret, b"secret-key-material-canary").unwrap();
    let logs = logs_dir(dir.path(), Some("acme"));
    std::fs::create_dir(&logs).unwrap();
    std::os::unix::fs::symlink(&secret, logs.join(FILE)).unwrap();
    std::fs::write(logs.join(format!("{FILE}.1")), "not json: secret-key-material-canary\n{\"level\":\"INFO\",\"fields\":{\"host\":\"a.example.com\"}}\n").unwrap();
    std::fs::create_dir_all(dir.path().join("acme/handles")).unwrap();
    std::fs::write(dir.path().join("acme/handles/h1"), b"handle-canary").unwrap();
    let report = bma_control::report::build(
        dir.path(),
        &["acme".to_owned()],
        &["ok    fine".to_owned()],
        7,
    )
    .unwrap();
    let archive = std::fs::read(&report.path).unwrap();
    let text = String::from_utf8_lossy(&archive);
    assert!(!text.contains("secret-key-material-canary") && !text.contains("handle-canary"));
    assert!(text.contains("a.example.com"));
    assert_eq!(report.skipped.len(), 1, "{report:?}");
    assert_eq!(report.skipped[0].0, "logs/acme/helper.log");
    assert_eq!(report.lines_left_out, 1);
    assert_eq!(
        std::fs::metadata(&report.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // `tar` reads it back.
    let listing = std::process::Command::new("tar")
        .arg("-tf")
        .arg(&report.path)
        .output()
        .unwrap();
    let names = String::from_utf8(listing.stdout).unwrap();
    assert_eq!(
        names.lines().collect::<Vec<_>>(),
        ["doctor.txt", "logs/acme/helper.log.1"]
    );
    // The same name twice is refused, never overwritten.
    assert!(bma_control::report::build(dir.path(), &[], &[], 7).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn follow_prints_new_lines_across_a_rotation_without_polling() {
    let dir = state_with("acme");
    let logs = logs_dir(dir.path(), Some("acme"));
    // 171 bytes in all: exactly one rotation while the follower watches.
    let limits = Limits {
        file_bytes: 150,
        files: 3,
    };
    let mut writer = Rotating::new(logs.clone(), limits);
    writer.write_line(b"{\"n\":0}\n").unwrap();
    let (tail, offset) = bma_control::log_read::tail(&logs.join(FILE), 10).unwrap();
    assert_eq!(tail, ["{\"n\":0}"]);
    let (tx, rx) = std::sync::mpsc::channel();
    // Watching before the first write: nothing written after this is missed.
    let follower = bma_control::log_read::Follower::new(&logs, offset).unwrap();
    let follower = std::thread::spawn(move || {
        follower.run(&mut |line| {
            tx.send(line.to_owned()).unwrap();
            line != "{\"n\":20}"
        })
    });
    for n in 1..=20 {
        writer
            .write_line(format!("{{\"n\":{n}}}\n").as_bytes())
            .unwrap();
    }
    let mut seen = Vec::new();
    while let Ok(line) = rx.recv_timeout(std::time::Duration::from_secs(5)) {
        seen.push(line);
        if seen.last().is_some_and(|l| l == "{\"n\":20}") {
            break;
        }
    }
    let expected: Vec<String> = (1..=20).map(|n| format!("{{\"n\":{n}}}")).collect();
    assert_eq!(seen, expected);
    follower.join().unwrap().unwrap();
}

/// The follower is held on line 1 while the writer finishes the file and rotates: the event of
/// line 1, read after that, finds the path already holding the new file. The old file's rest is
/// still read first, so no line is skipped.
#[cfg(target_os = "linux")]
#[test]
fn a_late_event_after_a_rotation_still_finishes_the_old_file() {
    let dir = state_with("acme");
    let logs = logs_dir(dir.path(), Some("acme"));
    let limits = Limits {
        file_bytes: 150,
        files: 3,
    };
    let mut writer = Rotating::new(logs.clone(), limits);
    writer.write_line(b"{\"n\":0}\n").unwrap();
    let (_, offset) = bma_control::log_read::tail(&logs.join(FILE), 10).unwrap();
    let follower = bma_control::log_read::Follower::new(&logs, offset).unwrap();
    writer.write_line(b"{\"n\":1}\n").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let follower = std::thread::spawn(move || {
        follower.run(&mut |line| {
            tx.send(line.to_owned()).unwrap();
            if line == "{\"n\":1}" {
                wait.recv().unwrap();
            }
            line != "{\"n\":20}"
        })
    });
    let first = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert_eq!(first, "{\"n\":1}");
    for n in 2..=20 {
        writer
            .write_line(format!("{{\"n\":{n}}}\n").as_bytes())
            .unwrap();
    }
    go.send(()).unwrap();
    let mut seen = vec![first];
    while let Ok(line) = rx.recv_timeout(std::time::Duration::from_secs(5)) {
        seen.push(line);
        if seen.last().is_some_and(|l| l == "{\"n\":20}") {
            break;
        }
    }
    let expected: Vec<String> = (1..=20).map(|n| format!("{{\"n\":{n}}}")).collect();
    assert_eq!(seen, expected);
    follower.join().unwrap().unwrap();
}
