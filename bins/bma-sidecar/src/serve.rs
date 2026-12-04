//! Serving and shutdown. On the stop signal: `/readyz` and every `/v1` route answer 503, the
//! listeners stop accepting, each connection finishes the call it is running and closes, and
//! after [`DRAIN`] every connection still open is cut. Then nothing holds the state but the
//! caller, whose drop drops the executor: its value cache zeroizes each entry as it goes
//! (`SecretBytes`), and the handles' bodies (already scrubbed) are freed.
//!
//! A connection is closed lingering ([`linger`]): an answer sent before the request was read to
//! its end (busy, over a limit, unauthorized) would otherwise be lost, because closing a socket
//! with unread bytes resets it and the client's system may drop the answer it had not read yet.
//!
//! An accept loop of its own over hyper's HTTP/1.1 server, not `axum::serve`: that one spawns
//! connections where a deadline cannot reach them, and a cut call must end at the deadline.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::http::{AppState, metrics_router, router};

/// How long calls in flight may run after the stop signal.
pub const DRAIN: Duration = Duration::from_secs(25);

/// The pause after a failed accept.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// How long a client may take to send a request head.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// The most request bytes read and discarded after the answer, before the socket is closed.
pub const LINGER_BYTES: usize = 64 * 1024;

/// The longest a closing connection waits for the client to finish or close.
pub const LINGER: Duration = Duration::from_secs(1);

/// How shutdown ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// Every call in flight finished.
    Drained,
    /// The drain deadline passed with calls still running; they were cut.
    Cut,
}

/// Serves the contract on `listener` and `/metrics` on `metrics` until `stop` resolves, then
/// drains for at most `drain`. A failed accept (out of descriptors, a reset) is logged and the
/// loop goes on after [`ACCEPT_BACKOFF`].
pub async fn serve(
    state: Arc<AppState>,
    listener: TcpListener,
    metrics: TcpListener,
    stop: impl Future<Output = ()>,
    drain: Duration,
) -> Stopped {
    let (tell, heard) = watch::channel(false);
    let mut connections = JoinSet::new();
    let (app, side) = (router(state.clone()), metrics_router(state.clone()));
    let mut stop = pin!(stop);
    loop {
        let next = tokio::select! {
            () = &mut stop => break,
            next = listener.accept() => next.map(|(tcp, _)| (tcp, &app)),
            next = metrics.accept() => next.map(|(tcp, _)| (tcp, &side)),
        };
        match next {
            Ok((tcp, router)) => connect(&mut connections, tcp, router, &heard),
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "accept failed");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
    drop((listener, metrics));
    state.drain();
    tracing::info!(drain_seconds = drain.as_secs(), "draining");
    let _ = tell.send(true);
    let all_done = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(drain, all_done).await.is_ok() {
        Stopped::Drained
    } else {
        connections.shutdown().await;
        Stopped::Cut
    }
}

/// Serves one connection until it closes, or closes it gracefully once `heard` says stop.
fn connect(
    connections: &mut JoinSet<()>,
    mut tcp: TcpStream,
    router: &Router,
    heard: &watch::Receiver<bool>,
) {
    let service = TowerToHyperService::new(router.clone());
    let heard = heard.clone();
    track(connections, async move {
        {
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT);
            // Borrowed: the socket is still ours when the connection ends, to close it lingering.
            let mut connection = pin!(builder.serve_connection(TokioIo::new(&mut tcp), service));
            let mut stopping = pin!(stopped(heard));
            let mut closing = false;
            loop {
                tokio::select! {
                    _ = connection.as_mut() => break,
                    () = &mut stopping, if !closing => {
                        closing = true;
                        connection.as_mut().graceful_shutdown();
                    }
                }
            }
        }
        linger(&mut tcp).await;
    });
}

/// Closes lingering: ends our side (the client reads the answer, then the end), then reads and
/// discards what the client still sends, at most [`LINGER_BYTES`] and [`LINGER`], and only then
/// lets the socket close. Nothing read here is kept or looked at.
async fn linger(tcp: &mut TcpStream) {
    if tcp.shutdown().await.is_err() {
        return;
    }
    let discard = async {
        let mut left = LINGER_BYTES;
        let mut chunk = [0u8; 4096];
        while left > 0 {
            match tcp.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => left = left.saturating_sub(read),
            }
        }
    };
    let _ = tokio::time::timeout(LINGER, discard).await;
}

/// Spawns `connection` into `connections` after dropping every connection that already ended,
/// so the set holds the open connections only, not every one since start.
fn track(connections: &mut JoinSet<()>, connection: impl Future<Output = ()> + Send + 'static) {
    while connections.try_join_next().is_some() {}
    connections.spawn(connection);
}

async fn stopped(mut heard: watch::Receiver<bool>) {
    let _ = heard.wait_for(|stop| *stop).await;
}

/// Resolves on SIGTERM or Ctrl-C (Ctrl-C only, off unix).
pub async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn ended_connections_are_dropped_as_new_ones_arrive() {
        let mut connections = JoinSet::new();
        for _ in 0..10_000 {
            track(&mut connections, async {});
            // On one thread the spawned task runs, and ends, at this yield.
            tokio::task::yield_now().await;
        }
        assert!(connections.len() <= 2, "{} kept", connections.len());
    }
}
