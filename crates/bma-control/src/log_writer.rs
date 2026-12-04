//! The file logs' writer thread. A `tracing` event never touches the disk on the thread that
//! emitted it (a runtime thread, a kill on its way to its answer): the line goes into a bounded
//! queue and one thread of its own writes it. When the queue is full the line is dropped and
//! counted, and the next line written is preceded by one that says how many were lost. A
//! [`LogFlush`] waits, bounded, for everything queued to be written: the binary calls it before it
//! exits.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// Lines queued before new ones are dropped.
pub const QUEUE: usize = 4096;

/// Where the writer thread puts a line: the enrolment's file set, or a test's recorder.
pub(crate) trait Sink: Send + 'static {
    /// Writes `line` for enrolment `org` (`None`: the daemon's own file).
    fn write(&mut self, org: Option<&str>, line: &str);
}

enum Job {
    Line { org: Option<String>, line: String },
    Flush(SyncSender<()>),
}

/// The sending half, held by the layer.
pub(crate) struct Writer {
    tx: SyncSender<Job>,
    pending: Arc<AtomicU64>,
    dropped: AtomicU64,
}

impl Writer {
    /// Starts the thread over `sink` with a queue of `capacity` lines. If the thread cannot be
    /// started every line is dropped and counted: logging never stops the daemon.
    pub(crate) fn spawn(sink: impl Sink, capacity: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel(capacity);
        let pending = Arc::new(AtomicU64::new(0));
        let lost = Arc::clone(&pending);
        let _ = std::thread::Builder::new()
            .name("bma-logs".to_owned())
            .spawn(move || run(sink, &rx, &lost));
        Self {
            tx,
            pending,
            dropped: AtomicU64::new(0),
        }
    }

    /// Queues `line` without waiting; a full queue drops it and counts the drop.
    pub(crate) fn send(&self, org: Option<String>, line: String) {
        if self.tx.try_send(Job::Line { org, line }).is_err() {
            self.pending.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lines dropped since the start.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// A handle that flushes this writer.
    pub(crate) fn flusher(&self) -> LogFlush {
        LogFlush(self.tx.clone())
    }
}

fn run(mut sink: impl Sink, rx: &Receiver<Job>, pending: &AtomicU64) {
    for job in rx {
        let lost = pending.swap(0, Ordering::Relaxed);
        if lost > 0 {
            sink.write(None, &dropped_line(lost));
        }
        match job {
            Job::Line { org, line } => sink.write(org.as_deref(), &line),
            Job::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// The line that says `lost` lines were dropped, in the file's own shape.
fn dropped_line(lost: u64) -> String {
    serde_json::json!({
        "ts": crate::log::now_ms(),
        "level": "WARN",
        "target": "bma.logs",
        "msg": "log lines dropped: the writer fell behind",
        "fields": { "dropped": lost },
    })
    .to_string()
}

/// Waits for the lines queued so far to be written.
#[derive(Clone)]
pub struct LogFlush(SyncSender<Job>);

impl LogFlush {
    /// Waits at most `bound` for every line queued before this call. `false` when the bound
    /// passed first or the writer is gone.
    #[must_use]
    pub fn flush(&self, bound: Duration) -> bool {
        let until = Instant::now() + bound;
        let (done, wait) = mpsc::sync_channel(1);
        let mut job = Job::Flush(done);
        loop {
            match self.0.try_send(job) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= until {
                        return false;
                    }
                    job = back;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        wait.recv_timeout(until.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Records lines; blocks while `gate` is held, like a disk that stalls.
    struct Stalled {
        gate: Arc<Mutex<()>>,
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl Sink for Stalled {
        fn write(&mut self, _: Option<&str>, line: &str) {
            let _held = self.gate.lock();
            self.lines.lock().unwrap().push(line.to_owned());
        }
    }

    #[test]
    fn a_stalled_disk_never_blocks_the_sender_and_the_drops_are_counted() {
        let gate = Arc::new(Mutex::new(()));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let stall = gate.lock().unwrap();
        let writer = Writer::spawn(
            Stalled {
                gate: Arc::clone(&gate),
                lines: Arc::clone(&lines),
            },
            4,
        );
        let started = Instant::now();
        for n in 0..1000 {
            writer.send(None, format!("line {n}"));
        }
        // Generous: the point is that 1000 sends against a stalled disk return at once.
        assert!(started.elapsed() < Duration::from_secs(2));
        // At most the queue plus the one line the thread holds got through.
        assert!(writer.dropped() >= 1000 - 5, "{}", writer.dropped());
        drop(stall);
        // The queue drains; a line sent after that is written, after the note on the drops.
        assert!(writer.flusher().flush(Duration::from_secs(10)));
        writer.send(None, "after".to_owned());
        assert!(writer.flusher().flush(Duration::from_secs(10)));
        let lines = lines.lock().unwrap();
        assert_eq!(lines.last().map(String::as_str), Some("after"));
        // Every drop is said in the file, in one note or a few (the thread may have taken a
        // line mid-burst).
        let said: u64 = lines
            .iter()
            .filter(|line| line.contains("log lines dropped"))
            .map(|line| {
                let note: serde_json::Value = serde_json::from_str(line).unwrap();
                note["fields"]["dropped"].as_u64().unwrap()
            })
            .sum();
        assert_eq!(said, writer.dropped());
    }

    #[test]
    fn a_flush_with_the_writer_stalled_gives_up_at_its_bound() {
        let gate = Arc::new(Mutex::new(()));
        let stall = gate.lock().unwrap();
        let writer = Writer::spawn(
            Stalled {
                gate: Arc::clone(&gate),
                lines: Arc::default(),
            },
            1,
        );
        writer.send(None, "one".to_owned());
        writer.send(None, "two".to_owned());
        let started = Instant::now();
        assert!(!writer.flusher().flush(Duration::from_millis(200)));
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(stall);
        assert!(writer.flusher().flush(Duration::from_secs(10)));
    }
}
