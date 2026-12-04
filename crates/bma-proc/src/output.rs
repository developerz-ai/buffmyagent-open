//! A run's output (slice step 3): its stdout and stderr as lines, each scrubbed by the broker's
//! [`Redactor`] before it leaves this module, with back-pressure and a byte counter.
//!
//! - Redaction runs on the raw stream, before lines are cut: a secret split across two reads
//!   (or two pipe writes) is still found, since the redactor holds back the tail of each chunk.
//!   At each newline the held tail is flushed (no form of a one-line secret contains a newline),
//!   so a complete line is never held back waiting for more output: a request/reply protocol on
//!   stdio does not stall. A multi-line secret ([`Needles::spans_lines`]) keeps the hold across
//!   newlines: safety over latency.
//! - A line longer than [`OutputLimits::line_max`] is delivered in pieces, `cut: true` on all
//!   but the last; bytes are bytes (binary output is not decoded).
//! - The channel is bounded: a slow reader stops the pipe reads, and the run blocks on its write.
//! - Past [`OutputLimits::cap`] bytes in all (256 MiB per run), one marker line and one
//!   [`Output::LogCapped`] are sent, then the rest is read and dropped so the run never wedges.
//!   The bytes the redactor still held at the cap are dropped, not flushed: a cut secret's
//!   prefix never leaves.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bma_broker::{Needles, Redactor};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

/// The marker line sent once at the cap.
pub const CAPPED_MARKER: &[u8] = b"[buffmyagent: output capped, the rest was not kept]";

/// Output bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputLimits {
    /// Bytes per run, both streams together.
    pub cap: u64,
    /// The longest piece of one line.
    pub line_max: usize,
}

impl Default for OutputLimits {
    fn default() -> Self {
        Self {
            cap: 256 * 1024 * 1024,
            line_max: 64 * 1024,
        }
    }
}

/// Which pipe a line came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// One item of a run's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// A line (or a piece of one), without its newline, already redacted.
    Line {
        /// Its pipe.
        stream: Stream,
        /// The bytes.
        bytes: Bytes,
        /// More of the same line follows.
        cut: bool,
    },
    /// The `log_capped` event: the cap was reached at `bytes`.
    LogCapped {
        /// The cap.
        bytes: u64,
    },
}

struct Shared {
    total: AtomicU64,
    capped: AtomicBool,
    limits: OutputLimits,
}

/// The lines of one run, in arrival order per pipe.
pub struct Lines {
    rx: mpsc::Receiver<Output>,
    shared: Arc<Shared>,
}

impl Lines {
    /// The next item; `None` once both pipes closed.
    pub async fn next(&mut self) -> Option<Output> {
        self.rx.recv().await
    }

    /// Bytes the run wrote so far, kept or not.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.shared.total.load(Ordering::SeqCst)
    }
}

/// Starts reading `stdout` and `stderr` on the current runtime.
// Runs start only on Unix (`child_unsupported.rs` elsewhere), so elsewhere nothing calls it.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn start<O, E>(stdout: O, stderr: E, needles: &Needles, limits: OutputLimits) -> Lines
where
    O: AsyncRead + Unpin + Send + 'static,
    E: AsyncRead + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::channel(64);
    let shared = Arc::new(Shared {
        total: AtomicU64::new(0),
        capped: AtomicBool::new(false),
        limits,
    });
    tokio::spawn(pump(
        stdout,
        Stream::Stdout,
        tx.clone(),
        shared.clone(),
        needles.clone(),
    ));
    tokio::spawn(pump(
        stderr,
        Stream::Stderr,
        tx,
        shared.clone(),
        needles.clone(),
    ));
    Lines { rx, shared }
}

struct Sink {
    stream: Stream,
    tx: mpsc::Sender<Output>,
    open: bool,
    pending: Vec<u8>,
    line_max: usize,
}

impl Sink {
    async fn send(&mut self, item: Output) {
        if self.open && self.tx.send(item).await.is_err() {
            // Nobody reads any more: keep draining the pipe so the run is never blocked.
            self.open = false;
        }
    }

    async fn line(&mut self, bytes: Vec<u8>, cut: bool) {
        let stream = self.stream;
        self.send(Output::Line {
            stream,
            bytes: Bytes::from(bytes),
            cut,
        })
        .await;
    }

    async fn feed(&mut self, clean: &[u8]) {
        for byte in clean {
            if *byte == b'\n' {
                let line = std::mem::take(&mut self.pending);
                self.line(line, false).await;
            } else {
                self.pending.push(*byte);
                if self.pending.len() >= self.line_max {
                    let piece = std::mem::take(&mut self.pending);
                    self.line(piece, true).await;
                }
            }
        }
    }

    async fn flush(&mut self) {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.line(line, false).await;
        }
    }
}

async fn pump<R: AsyncRead + Unpin>(
    mut pipe: R,
    stream: Stream,
    tx: mpsc::Sender<Output>,
    shared: Arc<Shared>,
    needles: Needles,
) {
    let by_line = !needles.spans_lines();
    let mut redactor = Some(Redactor::new(needles));
    let mut sink = Sink {
        stream,
        tx,
        open: true,
        pending: Vec::new(),
        line_max: shared.limits.line_max.max(1),
    };
    let cap = shared.limits.cap;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read = match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        let before = shared.total.fetch_add(read as u64, Ordering::SeqCst);
        let Some(active) = redactor.as_mut() else {
            continue;
        };
        let keep = usize::try_from(cap.saturating_sub(before)).map_or(read, |room| room.min(read));
        let clean = scrub(active, &buf[..keep], by_line);
        sink.feed(&clean).await;
        if keep < read {
            // The cap: what this pipe had cut is sent, what the redactor held is dropped.
            redactor = None;
            sink.flush().await;
            if !shared.capped.swap(true, Ordering::SeqCst) {
                sink.line(CAPPED_MARKER.to_vec(), false).await;
                sink.send(Output::LogCapped { bytes: cap }).await;
            }
        }
    }
    if let Some(mut active) = redactor {
        let tail = active.finish();
        sink.feed(&tail).await;
        sink.flush().await;
    }
}

/// `data` through `active`. With `by_line`, the redactor is flushed after each newline, so every
/// complete line leaves at once; a needle split across reads within a line is still held.
fn scrub(active: &mut Redactor, data: &[u8], by_line: bool) -> Vec<u8> {
    if !by_line {
        return active.push(data).to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut rest = data;
    while let Some(at) = rest.iter().position(|byte| *byte == b'\n') {
        out.extend_from_slice(&active.push(&rest[..=at]));
        out.extend_from_slice(&active.finish());
        rest = &rest[at + 1..];
    }
    out.extend_from_slice(&active.push(rest));
    out
}
