//! Newline JSON-RPC with one server, over the pipes `bma-proc` gives us. Everything the server
//! prints is hostile input.
//!
//! | Server does | We do |
//! |---|---|
//! | a line over [`MAX_LINE`] | its bytes are skipped; every call in flight ends `X_HOST_RESPONSE_TOO_LARGE` and the server is marked broken |
//! | answers an id we never sent, or one already answered | dropped: ids are ours, from a counter, never reused |
//! | sends a request (sampling, roots, elicitation, anything) | refused with JSON-RPC error `-32601`, never executed, through a queue of [`REFUSALS_MAX`]; a server that fills it is marked broken (`X_HOST_UNREACHABLE`, cause `server_requests`) |
//! | a notification | ignored |
//! | invalid UTF-8 or JSON | ignored |
//! | never answers | the call ends at its deadline or its `Cancel`, then `notifications/cancelled` is sent |
//! | exits, even with a process of it holding its output open (`Server::while_running`) | every call in flight ends `X_HOST_UNREACHABLE` |
//! | writes to stderr | kept in its [`Ring`] |
//!
//! [`Rpc::call`] is for a request that may act (`tools/call`): once its line was written, any end
//! without a reply (deadline, cancel, exit, an over-long line, a flood) is `X_HELPER_OFFLINE`
//! cause `outcome_unknown`, as a
//! dropped `exec` is: the server may have acted.
//!
//! Every line arrives already scrubbed of the server's own secrets: the spawn's redactor
//! (`bma_proc::output`) runs on the raw pipes before lines are cut, and flushes at each newline,
//! so a reply is never held back waiting for the next one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bma_capability::Cancel;
use bma_proc::{Lines, Output, Stream};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::ChildStdin;
use tokio::sync::{mpsc, oneshot};

use crate::fault::unwritten;
use crate::ring::Ring;

pub use crate::fault::Fault;

/// The longest line read from a server: 4 MiB, the shim's own cap (`bma_shim::line::MAX_LINE`).
pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// The longest a write to a stuck server may block the reader for a refusal.
pub(crate) const REFUSAL_WRITE: Duration = Duration::from_secs(5);
/// Refusals of server-initiated requests waiting to be written. A server that sends more without
/// reading our answers is marked broken.
pub const REFUSALS_MAX: usize = 64;

/// A server's answer: its `result`, or its JSON-RPC `error` object. Both are untrusted data.
pub type Reply = Result<Value, Value>;
pub(crate) type Outcome = Result<Reply, Fault>;
type Waiter = oneshot::Sender<Outcome>;

/// One server's JSON-RPC session.
pub struct Rpc {
    stdin: tokio::sync::Mutex<Option<ChildStdin>>,
    pub(crate) pending: Mutex<HashMap<u64, Waiter>>,
    next: AtomicU64,
    broken: AtomicBool,
    pub(crate) refusals: mpsc::Sender<String>,
    /// Its standard error, for `doctor`.
    pub stderr: Mutex<Ring>,
}

impl Rpc {
    /// A session writing to `stdin`; [`Rpc::read`] must run over the server's output, as the
    /// spawn scrubbed it.
    #[must_use]
    pub fn new(stdin: ChildStdin) -> Arc<Self> {
        let (refusals, queue) = mpsc::channel(REFUSALS_MAX);
        let rpc = Arc::new(Self {
            stdin: tokio::sync::Mutex::new(Some(stdin)),
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            broken: AtomicBool::new(false),
            refusals,
            stderr: Mutex::new(Ring::default()),
        });
        tokio::spawn(crate::refusals::write_refusals(Arc::downgrade(&rpc), queue));
        rpc
    }

    /// The server printed an over-long line or its output ended.
    #[must_use]
    pub fn broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }

    /// Closes the server's standard input (a polite stop).
    pub async fn close(&self) {
        self.stdin.lock().await.take();
    }

    pub(crate) async fn write(&self, line: String) -> Result<(), Fault> {
        self.write_marked(line, None).await
    }

    /// Writes `line`; `begun` turns true the moment its first byte may reach the server, so a
    /// write cut short is never reported as not written.
    async fn write_marked(&self, line: String, begun: Option<&AtomicBool>) -> Result<(), Fault> {
        let mut guard = self.stdin.lock().await;
        let stdin = guard.as_mut().ok_or(Fault::Write)?;
        if let Some(begun) = begun {
            begun.store(true, Ordering::SeqCst);
        }
        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|_| Fault::Write)?;
        stdin.flush().await.map_err(|_| Fault::Write)
    }

    /// Sends a notification.
    ///
    /// # Errors
    ///
    /// [`Fault::Write`] when the server's input is closed.
    pub async fn notify(&self, method: &str, params: &Value) -> Result<(), Fault> {
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":{},\"params\":{params}}}\n",
            Value::from(method)
        );
        self.write(line).await
    }

    /// Sends a request and waits for its answer, at most `timeout`, or until `cancel` fires.
    ///
    /// # Errors
    ///
    /// A [`Fault`]; on a timeout or a cancel the server is told with `notifications/cancelled`.
    pub async fn request(
        &self,
        method: &str,
        params: &(impl std::fmt::Display + ?Sized),
        timeout: Duration,
        cancel: Cancel,
    ) -> Result<Reply, Fault> {
        self.exchange(method, params, timeout, cancel).await.0
    }

    /// As [`Rpc::request`], for a request that may act: once its line was written, any end
    /// without a reply (deadline, cancel, exit, an over-long line, a flood) is [`Fault::Unknown`].
    ///
    /// # Errors
    ///
    /// A [`Fault`].
    pub async fn call(
        &self,
        method: &str,
        params: &(impl std::fmt::Display + ?Sized),
        timeout: Duration,
        cancel: Cancel,
    ) -> Result<Reply, Fault> {
        match self.exchange(method, params, timeout, cancel).await {
            (Err(_), true) => Err(Fault::Unknown),
            (outcome, _) => outcome,
        }
    }

    /// The outcome, and whether the request's line began to be written.
    async fn exchange(
        &self,
        method: &str,
        params: &(impl std::fmt::Display + ?Sized),
        timeout: Duration,
        mut cancel: Cancel,
    ) -> (Result<Reply, Fault>, bool) {
        if self.broken() {
            return (Err(Fault::Exited), false);
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        match self.pending.lock() {
            Ok(mut pending) => pending.insert(id, tx),
            Err(_) => return (Err(Fault::Exited), false),
        };
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{},\"params\":{params}}}\n",
            Value::from(method)
        );
        let written = AtomicBool::new(false);
        let exchange = async {
            match self.write_marked(line, Some(&written)).await {
                Ok(()) => rx.await.unwrap_or(Err(Fault::Exited)),
                Err(_) => Err(unwritten(rx).await),
            }
        };
        let outcome = tokio::select! {
            outcome = tokio::time::timeout(timeout, exchange) => outcome.unwrap_or(Err(Fault::Timeout)),
            () = cancel.cancelled() => Err(Fault::Cancelled),
        };
        if outcome.is_err() {
            self.forget(id);
        }
        if matches!(outcome, Err(Fault::Timeout | Fault::Cancelled)) {
            let note = json!({ "requestId": id, "reason": "cancelled" });
            let _ =
                tokio::time::timeout(REFUSAL_WRITE, self.notify("notifications/cancelled", &note))
                    .await;
        }
        (outcome, written.load(Ordering::SeqCst))
    }

    fn forget(&self, id: u64) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&id);
        }
    }

    pub(crate) fn fail_all(&self, fault: Fault) {
        self.broken.store(true, Ordering::SeqCst);
        let waiters: Vec<Waiter> = match self.pending.lock() {
            Ok(mut pending) => pending.drain().map(|(_, waiter)| waiter).collect(),
            Err(_) => Vec::new(),
        };
        for waiter in waiters {
            let _ = waiter.send(Err(fault));
        }
    }

    /// Reads the server's output until it ends: answers go to their waiters, requests are refused,
    /// stderr goes to the ring.
    pub async fn read(self: Arc<Self>, mut lines: Lines) {
        let mut line: Vec<u8> = Vec::new();
        let mut over = false;
        while let Some(item) = lines.next().await {
            let Output::Line { stream, bytes, cut } = item else {
                continue;
            };
            if stream == Stream::Stderr {
                if let Ok(mut ring) = self.stderr.lock() {
                    ring.push(&bytes, cut);
                }
                continue;
            }
            if !over && line.len() + bytes.len() > MAX_LINE {
                over = true;
                line = Vec::new();
            }
            if !over {
                line.extend_from_slice(&bytes);
            }
            if cut {
                continue;
            }
            if over {
                tracing::warn!("a stdio server printed a line over 4 MiB: its calls end");
                self.fail_all(Fault::TooLong);
            } else {
                self.dispatch(&line);
            }
            line = Vec::new();
            over = false;
        }
        self.fail_all(Fault::Exited);
    }

    fn dispatch(&self, line: &[u8]) {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return;
        };
        let Some(object) = message.as_object() else {
            return;
        };
        let id = object.get("id");
        if object.contains_key("method") {
            if let Some(id) = id.filter(|id| echoable(id)) {
                self.refuse(id.clone());
            }
            return;
        }
        let Some(id) = id.and_then(Value::as_u64) else {
            return;
        };
        let reply = match (object.get("result"), object.get("error")) {
            (Some(result), None) => Ok(result.clone()),
            (None, Some(error)) => Err(error.clone()),
            _ => return,
        };
        let waiter = self
            .pending
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(&id));
        match waiter {
            Some(waiter) => {
                let _ = waiter.send(Ok(reply));
            }
            None => tracing::debug!("a stdio server answered an id that is not waiting: dropped"),
        }
    }
}

/// An id we may write back: a number, or a short string.
fn echoable(id: &Value) -> bool {
    id.is_number() || id.as_str().is_some_and(|text| text.len() <= 128)
}
