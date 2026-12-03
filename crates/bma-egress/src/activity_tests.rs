#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";
const T0: u64 = 1_900_000_000;

fn id() -> ConnectionId {
    ConnectionId::from_str(A).unwrap()
}

#[test]
fn counts_fall_out_of_the_day_and_the_month() {
    let dir = tempfile::tempdir().unwrap();
    record(dir.path(), T0, id(), "API.example.com", 100).unwrap();
    record(dir.path(), T0 + 60, id(), "api.example.com", 50).unwrap();
    let now = summary(dir.path(), T0 + 120);
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].host, "api.example.com");
    assert_eq!((now[0].calls_24h, now[0].bytes_24h), (2, 150));
    assert_eq!((now[0].calls_30d, now[0].bytes_30d), (2, 150));
    let later = summary(dir.path(), T0 + 2 * DAY);
    assert_eq!((later[0].calls_24h, later[0].calls_30d), (0, 2));
    assert!(summary(dir.path(), T0 + 31 * DAY).is_empty());
}

#[test]
fn a_host_that_is_a_url_or_path_is_never_recorded() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["https://x.example.com/a?b", "x.example.com/secret", "a b"] {
        assert!(matches!(
            record(dir.path(), T0, id(), bad, 1),
            Err(WriteError::Invalid)
        ));
    }
    assert!(!dir.path().join(ACTIVITY_FILE).exists());
}

#[test]
fn the_file_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    for n in 0..(MAX_ROWS + 20) {
        let host = format!("h{n}.example.com");
        record(dir.path(), T0 + n as u64 * HOUR, id(), &host, 1_000_000).unwrap();
    }
    let rows = summary(dir.path(), T0 + (MAX_ROWS as u64 + 20) * HOUR);
    assert!(rows.len() <= MAX_ROWS);
    assert!(rows.iter().all(|row| row.host != "h0.example.com"));
    let size = std::fs::metadata(dir.path().join(ACTIVITY_FILE))
        .unwrap()
        .len();
    assert!(size < MAX_BYTES, "{size}");
}

#[test]
fn a_broken_file_starts_over() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(ACTIVITY_FILE), "{").unwrap();
    assert!(summary(dir.path(), T0).is_empty());
    record(dir.path(), T0, id(), "api.example.com", 1).unwrap();
    assert_eq!(summary(dir.path(), T0).len(), 1);
}
