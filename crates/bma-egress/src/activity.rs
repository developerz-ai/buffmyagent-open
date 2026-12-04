//! Activity, local only (`105/18` step 6): per connection and host, how many calls and how many
//! bytes in the last 24 hours and 30 days, for `buffmyagent egress activity`. No URL, no path, no
//! body, no person: a row is a connection id, a host and counters. Never sent anywhere.
//!
//! `activity.json` holds hour buckets (24 kept) and day buckets (30 kept) per row, at most
//! [`MAX_ROWS`] rows (the row idle longest goes first), so the file stays under about 0.5 MB.
//! A file that does not read starts over: activity is advice, not a record anyone relies on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};

use crate::store::{WriteError, host_text, read_bounded, write_atomic};

/// The file name inside the enrolment's directory.
pub const ACTIVITY_FILE: &str = "activity.json";

/// The most rows kept.
pub const MAX_ROWS: usize = 256;

const MAX_BYTES: u64 = 1024 * 1024;
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;

/// `[bucket, calls, bytes]`.
type Bucket = (u64, u64, u64);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    connection: ConnectionId,
    host: String,
    hours: Vec<Bucket>,
    days: Vec<Bucket>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    rows: Vec<Row>,
}

/// One row of `egress activity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// The connection.
    pub connection: ConnectionId,
    /// The host it reached.
    pub host: String,
    /// Calls in the last 24 hours.
    pub calls_24h: u64,
    /// Bytes in the last 24 hours.
    pub bytes_24h: u64,
    /// Calls in the last 30 days.
    pub calls_30d: u64,
    /// Bytes in the last 30 days.
    pub bytes_30d: u64,
}

// One writer at a time per enrolment in this process: the daemon records from concurrent calls,
// and one enrolment's disk never waits on another's.
static LOCKS: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

/// The writer lock of the enrolment in `dir`.
fn lock_for(dir: &Path) -> Arc<Mutex<()>> {
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(locks.entry(dir.to_path_buf()).or_default())
}

fn load(dir: &Path) -> File {
    read_bounded(&dir.join(ACTIVITY_FILE), MAX_BYTES)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn bump(buckets: &mut Vec<Bucket>, at: u64, keep: u64, bytes: u64) {
    // Saturating: the numbers come from a file.
    buckets.retain(|(bucket, _, _)| bucket.saturating_add(keep) > at && *bucket <= at);
    match buckets.iter_mut().find(|(bucket, _, _)| *bucket == at) {
        Some(found) => {
            found.1 = found.1.saturating_add(1);
            found.2 = found.2.saturating_add(bytes);
        }
        None => buckets.push((at, 1, bytes)),
    }
}

fn last(row: &Row) -> u64 {
    row.hours
        .iter()
        .map(|(at, _, _)| at.saturating_mul(HOUR))
        .max()
        .unwrap_or(0)
}

/// Counts one call of `connection` to `host` that moved `bytes`, at unix second `now`. It
/// reads, writes and syncs a file: call it off an async runtime's workers (the daemon runs it on
/// the blocking pool).
///
/// # Errors
///
/// [`WriteError::Invalid`] for a host that is not an exact host; the disk refused.
pub fn record(
    dir: &Path,
    now: u64,
    connection: ConnectionId,
    host: &str,
    bytes: u64,
) -> Result<(), WriteError> {
    let host = host_text(host).ok_or(WriteError::Invalid)?;
    let lock = lock_for(dir);
    let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let mut file = load(dir);
    let at = file
        .rows
        .iter()
        .position(|row| row.connection == connection && row.host == host);
    let index = match at {
        Some(index) => index,
        None => {
            if file.rows.len() >= MAX_ROWS
                && let Some((oldest, _)) = file.rows.iter().enumerate().min_by_key(|(_, r)| last(r))
            {
                file.rows.swap_remove(oldest);
            }
            file.rows.push(Row {
                connection,
                host,
                hours: Vec::new(),
                days: Vec::new(),
            });
            file.rows.len() - 1
        }
    };
    if let Some(row) = file.rows.get_mut(index) {
        bump(&mut row.hours, now / HOUR, 24, bytes);
        bump(&mut row.days, now / DAY, 30, bytes);
    }
    let bytes = serde_json::to_vec(&file).map_err(|_| WriteError::Invalid)?;
    write_atomic(dir, ACTIVITY_FILE, &bytes)?;
    Ok(())
}

fn sum(buckets: &[Bucket], now: u64, keep: u64) -> (u64, u64) {
    buckets
        .iter()
        .filter(|(at, _, _)| at.saturating_add(keep) > now && *at <= now)
        .fold((0, 0), |(calls, bytes), (_, c, b)| {
            (calls.saturating_add(*c), bytes.saturating_add(*b))
        })
}

/// Every row with any call in the last 30 days, as of unix second `now`, busiest first.
#[must_use]
pub fn summary(dir: &Path, now: u64) -> Vec<Summary> {
    let mut rows: Vec<Summary> = load(dir)
        .rows
        .into_iter()
        .map(|row| {
            let (calls_24h, bytes_24h) = sum(&row.hours, now / HOUR, 24);
            let (calls_30d, bytes_30d) = sum(&row.days, now / DAY, 30);
            Summary {
                connection: row.connection,
                host: row.host,
                calls_24h,
                bytes_24h,
                calls_30d,
                bytes_30d,
            }
        })
        .filter(|row| row.calls_30d > 0)
        .collect();
    rows.sort_by(|a, b| b.calls_30d.cmp(&a.calls_30d).then(a.host.cmp(&b.host)));
    rows
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
