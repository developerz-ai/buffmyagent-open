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
//! With a certificate the contract's port speaks TLS ([`crate::tls`]): the handshake runs in the
//! connection's own task and within [`HANDSHAKE_TIMEOUT`], so a slow client holds up nobody, and
//! a stop ends it at once.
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::http::{AppState, metrics_router, router};
use crate::tls::Tls;

/// How long calls in flight may run after the stop signal.
pub const DRAIN: Duration = Duration::from_secs(25);

/// The pause after a failed accept.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// How long a client may take for the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Serves the contract on `listener`, over `tls` when there is one, and `/metrics` on `metrics`
/// until `stop` resolves, then drains for at most `drain`. A failed accept (out of descriptors, a reset) is logged and the
/// loop goes on after [`ACCEPT_BACKOFF`].
pub async fn serve(
    state: Arc<AppState>,
    listener: TcpListener,
    tls: Option<Arc<Tls>>,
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
            next = listener.accept() => next.map(|(tcp, _)| (tcp, &app, tls.as_deref())),
            next = metrics.accept() => next.map(|(tcp, _)| (tcp, &side, None)),
        };
        match next {
            Ok((tcp, router, None)) => {
                track(
                    &mut connections,
                    connect(tcp, router.clone(), heard.clone()),
                );
            }
            Ok((tcp, router, Some(tls))) => {
                let (acceptor, router, heard) = (tls.acceptor(), router.clone(), heard.clone());
                track(&mut connections, async move {
                    let shaken = tokio::select! {
                        shaken = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)) => shaken,
                        // No call runs on it yet: a stop does not wait for it.
                        () = stopped(heard.clone()) => return,
                    };
                    match shaken {
                        Ok(Ok(stream)) => connect(stream, router, heard).await,
                        Ok(Err(error)) => tracing::info!(%error, "tls refused"),
                        Err(_) => tracing::info!("tls handshake timed out"),
                    }
                });
            }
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
async fn connect<S>(mut stream: S, router: Router, heard: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let service = TowerToHyperService::new(router);
    {
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT);
        // Borrowed: the socket is still ours when the connection ends, to close it lingering.
        let mut connection = pin!(builder.serve_connection(TokioIo::new(&mut stream), service));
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
    linger(&mut stream).await;
}

/// Closes lingering: ends our side (the client reads the answer, then the end), then reads and
/// discards what the client still sends, at most [`LINGER_BYTES`] and [`LINGER`], and only then
/// lets the socket close. Nothing read here is kept or looked at.
async fn linger<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    // hyper already ended our side when the connection finished; a second end can be refused
    // on some systems, and the discard below runs either way (a gone peer reads as the end).
    let _ = stream.shutdown().await;
    let discard = async {
        let mut left = LINGER_BYTES;
        let mut chunk = [0u8; 4096];
        while left > 0 {
            let room = left.min(chunk.len());
            match stream.read(&mut chunk[..room]).await {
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
    use tokio::net::TcpStream;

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

    /// A connected pair: the server's end and the client's.
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (listener.accept().await.unwrap().0, client)
    }

    #[tokio::test]
    async fn a_client_that_trickles_is_cut_at_the_linger_time_in_total() {
        let (mut server, mut client) = pair().await;
        let trickle = tokio::spawn(async move {
            // A byte well inside every second, for longer than any per-read timeout would allow.
            for _ in 0..40 {
                if client.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let started = std::time::Instant::now();
        linger(&mut server).await;
        let took = started.elapsed();
        assert!(took >= LINGER, "cut early: {took:?}");
        assert!(took < LINGER * 2, "not cut at the bound: {took:?}");
        trickle.abort();
    }

    #[tokio::test]
    async fn a_client_that_floods_is_cut_at_the_linger_bytes() {
        let (mut server, mut client) = pair().await;
        // Writes for as long as the socket takes it, and counts what it sent: only the cap ends
        // the discard, since the client never closes.
        let flood = tokio::spawn(async move {
            let block = [0u8; 8192];
            let mut sent = 0usize;
            while sent < LINGER_BYTES * 64 && client.write_all(&block).await.is_ok() {
                sent += block.len();
            }
        });
        let started = std::time::Instant::now();
        linger(&mut server).await;
        assert!(
            started.elapsed() < LINGER,
            "the byte cap did not end the discard"
        );
        flood.abort();
    }

    #[tokio::test]
    async fn a_client_that_closes_ends_the_linger_at_once() {
        let (mut server, client) = pair().await;
        drop(client);
        let started = std::time::Instant::now();
        linger(&mut server).await;
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
