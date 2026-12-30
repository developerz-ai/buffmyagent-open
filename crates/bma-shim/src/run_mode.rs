//! Run mode on the local socket (slice step 6), both ends.
//!
//! - [`connect`]: `buffmyagent mcp --run <handle>`. Sends the handle, then copies stdin to the
//!   socket and the socket to stdout. This process never holds a token.
//! - [`serve_run`]: the daemon's side. Reads the handle, asks [`RunHandles::admit`] with the
//!   peer's credentials, then serves the lines with the run's [`Forwarder`] until the shim closes
//!   or the run ends.
//!
//! The peer is the process `SO_PEERCRED` recorded at `connect`, and its tree is read the moment
//! the daemon accepts. A peer that connects, hands the socket on and exits, with its pid reused
//! by a process of the run before that read, would pass; closing that window needs
//! `SO_PEERPIDFD` (Linux 6.5), a follow-up.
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
use crate::run_gate::{Hello, MAX_HELLO, Peer, Processes, RunHandles, RunTree, Welcome};
use crate::serve::serve;

/// How long the daemon waits for a shim's handshake line.
pub const HELLO_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// Connects to the daemon's `socket`. Who listens there is asked before anything is sent: another
/// user's program could answer in the daemon's place, and a handle is for the daemon alone.
///
/// # Errors
///
/// Nobody listens, or the disk refused; `PermissionDenied` also when another user listens.
pub async fn dial(socket: &Path) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect(socket).await?;
    of_this_user(stream.peer_cred()?.uid(), own_uid())?;
    Ok(stream)
}

fn of_this_user(listener: u32, own: u32) -> std::io::Result<()> {
    if listener == own {
        return Ok(());
    }
    tracing::warn!("another user listens on the daemon's socket: nothing was sent");
    Err(std::io::ErrorKind::PermissionDenied.into())
}

/// Joins the run behind `handle` at the daemon's `socket`, then relays `input` and `output`
/// until either side closes.
pub async fn connect<R, W>(socket: &Path, handle: &str, input: R, output: W) -> Result<(), Code>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stream = dial(socket).await.map_err(|_| Code::HelperOffline)?;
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
/// holds the run's token. When the run ends, the socket is closed and every request still in
/// flight on it is dropped: nothing is sent with the run's token after its end.
pub async fn serve_run(
    stream: UnixStream,
    handles: &RunHandles,
    forwarder_for: impl FnOnce(&str) -> Option<Arc<Forwarder>>,
) -> Result<(), Code> {
    // Read the peer's tree before anything else: the shorter the time between its connect and
    // this read, the smaller the window for its pid to be reused by another process.
    let seen = handles.observe(peer_of(&stream)?);
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let hello = tokio::time::timeout(HELLO_WINDOW, read_line::<Hello, _>(&mut read))
        .await
        .unwrap_or(Err(Code::HelperRunHandleRefused));
    let admitted = hello
        .and_then(|hello| handles.admit(&hello.run_handle, seen))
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
    fn tree_of(&self, pid: i32) -> Option<RunTree> {
        use rustix::process::{Pid, getpgid, getsid};
        let pid = Pid::from_raw(pid)?;
        Some(RunTree {
            session: getsid(Some(pid)).ok()?.as_raw_nonzero().get(),
            group: getpgid(Some(pid)).ok()?.as_raw_nonzero().get(),
        })
    }

    #[cfg(target_os = "linux")]
    fn above(&self, pid: i32) -> Option<Vec<i32>> {
        let mut read = None;
        // Again when a parent could not be read: it ended, and its children moved up meanwhile.
        for _ in 0..3 {
            let (above, whole) = parents(pid)?;
            if whole {
                return Some(above);
            }
            read = Some(above);
        }
        // Still not: another user's process, on a system that hides those (`hidepid`). A run's
        // own processes and the daemon are this user's.
        read
    }
}

/// The deepest chain of parents read, far past any shell's.
#[cfg(target_os = "linux")]
const MAX_PARENTS: usize = 256;

/// The parents of `pid` up to the first one that cannot be read, and whether that was the end.
/// `None` when `pid` itself cannot be read, or lies too deep.
#[cfg(target_os = "linux")]
fn parents(pid: i32) -> Option<(Vec<i32>, bool)> {
    let mut above = vec![parent_of(pid)?];
    while above.len() < MAX_PARENTS {
        match above.last().map(|at| (*at, parent_of(*at))) {
            Some((0, _)) => {
                above.pop();
                return Some((above, true));
            }
            Some((_, Some(parent))) => above.push(parent),
            _ => return Some((above, false)),
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parent_of(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (name) state ppid …`: the name may hold spaces and parentheses.
    let fields = stat.rsplit_once(')')?.1;
    fields.split_whitespace().nth(1)?.parse().ok()
}

/// This process's session: no run may share it.
#[must_use]
pub fn own_session() -> Option<i32> {
    rustix::process::getsid(None)
        .ok()
        .map(|sid| sid.as_raw_nonzero().get())
}

/// This process's user: the only one whose runs the daemon admits.
#[must_use]
pub fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listener_of_another_user_is_refused() {
        assert!(of_this_user(1000, 1000).is_ok());
        for other in [0, 1001] {
            let refused = of_this_user(other, 1000).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}
