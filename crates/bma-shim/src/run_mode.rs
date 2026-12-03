//! Run mode on the local socket (slice step 6), both ends.
//!
//! - [`connect`]: `buffmyagent mcp --run <handle>`. Sends the handle, then copies stdin to the
//!   socket and the socket to stdout. This process never holds a token.
//! - [`serve_run`]: the daemon's side. Reads the handle, asks [`RunHandles::admit`] with the
//!   peer's credentials, then serves the lines with the run's [`Forwarder`] until the shim closes
//!   or the run ends.
//!
//! Unix sockets only. Windows (a named pipe and `GetNamedPipeClientProcessId` against the run's
//! job object) comes with `bma-proc`'s job objects; until then run mode there is
//! [`Code::HelperUnsupported`].

use std::path::Path;
use std::sync::Arc;

use bma_types::Code;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::forward::Forwarder;
use crate::line::{Line, LineReader};
use crate::run_gate::{Hello, MAX_HELLO, Peer, Processes, RunHandles, Welcome};
use crate::serve::serve;

/// Joins the run behind `handle` at the daemon's `socket`, then relays `input` and `output`
/// until either side closes.
pub async fn connect<R, W>(socket: &Path, handle: &str, input: R, output: W) -> Result<(), Code>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|_| Code::HelperOffline)?;
    let (read, mut write) = stream.into_split();
    let hello = serde_json::to_string(&Hello {
        run_handle: handle.to_owned(),
    })
    .map_err(|_| Code::HelperRunHandleRefused)?;
    write
        .write_all(format!("{hello}\n").as_bytes())
        .await
        .map_err(|_| Code::HelperOffline)?;
    let mut read = BufReader::new(read);
    let welcome = read_line::<Welcome, _>(&mut read).await?;
    if !welcome.ok {
        return Err(welcome.code.unwrap_or(Code::HelperRunHandleRefused));
    }
    let (mut input, mut output) = (input, output);
    let up = async {
        let _ = tokio::io::copy(&mut input, &mut write).await;
        let _ = write.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy_buf(&mut read, &mut output).await;
        let _ = output.flush().await;
    };
    // The daemon closing the socket ends the run's tools: stop reading stdin then.
    tokio::select! {
        () = down => {}
        () = async { up.await; std::future::pending::<()>().await } => {}
    }
    Ok(())
}

/// The daemon's side of one socket. `forwarder_for` gives the admitted run's forwarder, which
/// holds the run's token.
pub async fn serve_run(
    stream: UnixStream,
    handles: &RunHandles,
    forwarder_for: impl FnOnce(&str) -> Option<Arc<Forwarder>>,
) -> Result<(), Code> {
    let peer = peer_of(&stream)?;
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let admitted = read_line::<Hello, _>(&mut read)
        .await
        .and_then(|hello| handles.admit(&hello.run_handle, peer))
        .and_then(|admitted| {
            let forwarder = forwarder_for(&admitted.run).ok_or(Code::HelperRunHandleRefused)?;
            Ok((admitted, forwarder))
        });
    let welcome = match &admitted {
        Ok(_) => Welcome {
            ok: true,
            code: None,
        },
        Err(code) => Welcome {
            ok: false,
            code: Some(*code),
        },
    };
    let line = serde_json::to_string(&welcome).map_err(|_| Code::HelperRunHandleRefused)?;
    let _ = write.write_all(format!("{line}\n").as_bytes()).await;
    let (mut admitted, forwarder) = admitted?;
    tokio::select! {
        _ = serve(read, write, forwarder) => {}
        _ = admitted.ended.wait_for(|ended| *ended) => {}
    }
    Ok(())
}

async fn read_line<T: serde::de::DeserializeOwned, R: AsyncBufRead + Unpin>(
    read: &mut R,
) -> Result<T, Code> {
    match LineReader::with_max(read, MAX_HELLO).next().await {
        Ok(Some(Line::Text(text))) => {
            serde_json::from_slice(&text).map_err(|_| Code::HelperRunHandleRefused)
        }
        _ => Err(Code::HelperRunHandleRefused),
    }
}

/// The peer's process and user, from the socket (`SO_PEERCRED`, `LOCAL_PEERCRED`).
pub fn peer_of(stream: &UnixStream) -> Result<Peer, Code> {
    let credentials = stream
        .peer_cred()
        .map_err(|_| Code::HelperRunHandleRefused)?;
    Ok(Peer {
        pid: credentials.pid(),
        uid: credentials.uid(),
    })
}

/// The operating system's process table.
pub struct OsProcesses;

impl Processes for OsProcesses {
    fn group_of(&self, pid: i32) -> Option<i32> {
        let pid = rustix::process::Pid::from_raw(pid)?;
        rustix::process::getpgid(Some(pid))
            .ok()
            .map(rustix::process::Pid::as_raw_nonzero)
            .map(std::num::NonZeroI32::get)
    }
}

/// This process's user: the only one whose runs the daemon admits.
#[must_use]
pub fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}
