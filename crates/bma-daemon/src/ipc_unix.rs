//! The Unix socket itself: where it may lie, bind, accept, peek, serve.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bma_shim::run_mode::{HELLO_WINDOW, own_uid, peer_of, serve_run};
use bma_types::Code;
use rustix::net::RecvFlags;
use tokio::io::{AsyncWriteExt, BufReader, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use super::{ControlPlane, MAX_LINE, Opening, Unanswered, admit_peer, opening, peer_answer};
use crate::runs::Runs;
use crate::state::{DirError, check_private, private_dir};

/// The longest path a Unix socket can have, in bytes: `sun_path` without its closing NUL.
pub const MAX_SOCKET_PATH: usize = if cfg!(target_os = "linux") { 107 } else { 103 };

/// Why [`bind`] will refuse `path`, and a command will not ask there, for a person to read: it is
/// too long, or its folder is not theirs alone. `None` when neither is in the way. [`bind`] and
/// [`check_place`] decide; a code cannot say this.
#[must_use]
pub fn path_refusal(path: &Path) -> Option<String> {
    let bytes = path.as_os_str().len();
    if bytes > MAX_SOCKET_PATH {
        return Some(format!(
            "the path of its local socket is {bytes} bytes long, and this system allows \
             {MAX_SOCKET_PATH}: set BMA_DAEMON_SOCKET to a shorter path"
        ));
    }
    const ELSEWHERE: &str = "set BMA_DAEMON_SOCKET to a path in a folder that is yours alone, for \
                             the daemon and for every command";
    match check_private(path.parent()?) {
        Err(DirError::Open(dir)) => {
            let meta = std::fs::metadata(&dir).ok()?;
            if meta.uid() != own_uid() {
                return Some(format!(
                    "the folder of its local socket, {}, belongs to another user: {ELSEWHERE}",
                    dir.display()
                ));
            }
            let rights = meta.permissions().mode() & 0o7777;
            Some(format!(
                "other users can change the folder of its local socket, {} (rights {rights:o}): \
                 run `chmod 700` on it if only you use it, or {ELSEWHERE}",
                dir.display()
            ))
        }
        Err(DirError::NotADirectory(dir)) => Some(format!(
            "in place of the folder of its local socket, {}, there is a link or a file: remove it \
             if it is yours, or {ELSEWHERE}",
            dir.display()
        )),
        _ => None,
    }
}

/// Refuses to ask at `path` when its folder is not this user's alone, as [`bind`] refuses to
/// listen there: what lies in it may be somebody else's.
///
/// # Errors
///
/// [`Unanswered::NotRunning`] with no folder, or a path no socket can have; [`Unanswered::NotOurs`]
/// for a folder that is a link, another user's or open to others; [`Unanswered::Unconfirmed`] when
/// the disk does not say.
pub fn check_place(path: &Path) -> Result<(), Unanswered> {
    let folder = path
        .parent()
        .filter(|_| path.as_os_str().len() <= MAX_SOCKET_PATH)
        .ok_or(Unanswered::NotRunning)?;
    check_private(folder).map_err(|why| match why {
        DirError::Io(_, error) if error.kind() == std::io::ErrorKind::NotFound => {
            Unanswered::NotRunning
        }
        DirError::Io(..) => Unanswered::Unconfirmed,
        _ => Unanswered::NotOurs,
    })
}

/// Binds the socket at `path`: its directory made or checked 0700, a stale socket file removed,
/// the socket itself set 0600.
///
/// # Errors
///
/// `X_HELPER_BUSY` when a daemon already answers there; `X_HELPER_ENROLMENT_INVALID` when the
/// directory is open to others or the socket cannot be made.
pub async fn bind(path: &Path) -> Result<UnixListener, Code> {
    let dir = path.parent().ok_or(Code::HelperEnrolmentInvalid)?;
    private_dir(dir)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if UnixStream::connect(path).await.is_ok() {
            return Err(Code::HelperBusy);
        }
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(Code::HelperEnrolmentInvalid);
        }
        std::fs::remove_file(path).map_err(|_| Code::HelperEnrolmentInvalid)?;
    }
    let listener = UnixListener::bind(path).map_err(|_| Code::HelperEnrolmentInvalid)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Code::HelperEnrolmentInvalid)?;
    Ok(listener)
}

/// Accepts until `stop` turns true. Each connection runs on its own task.
pub async fn serve(
    listener: UnixListener,
    control: Arc<dyn ControlPlane>,
    runs: Arc<Runs>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = stop.wait_for(|stop| *stop) => break,
        };
        let Ok((stream, _)) = accepted else {
            continue;
        };
        let control = Arc::clone(&control);
        let runs = Arc::clone(&runs);
        tokio::spawn(async move {
            if let Err(code) = connection(stream, control, runs).await {
                tracing::debug!(%code, "local connection closed");
            }
        });
    }
}

async fn connection(
    stream: UnixStream,
    control: Arc<dyn ControlPlane>,
    runs: Arc<Runs>,
) -> Result<(), Code> {
    let peer = peer_of(&stream)?;
    admit_peer(peer, own_uid())?;
    // Read now, while the process that connected is the one at the other end.
    let handles = runs.handles();
    let inside = handles.inside_a_run(handles.observe(peer));
    match peek_opening(&stream).await? {
        Opening::Run => {
            serve_run(stream, runs.handles(), |admitted| {
                runs.forwarder_for(admitted)
            })
            .await
        }
        Opening::Control => control_line(stream, control.as_ref(), inside).await,
        Opening::Unknown | Opening::Short => Err(Code::HelperUnsupported),
    }
}

/// Peeks at the first bytes until they tell what the connection is, within the handshake window.
async fn peek_opening(stream: &UnixStream) -> Result<Opening, Code> {
    let until = Instant::now() + HELLO_WINDOW;
    let mut head = [0_u8; 16];
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        tokio::time::timeout(remaining, stream.readable())
            .await
            .map_err(|_| Code::HelperTimeout)?
            .map_err(|_| Code::HelperOffline)?;
        let peeked = stream.try_io(Interest::READABLE, || {
            rustix::net::recv(stream, &mut head[..], RecvFlags::PEEK | RecvFlags::DONTWAIT)
                .map(|(n, _)| n)
                .map_err(std::io::Error::from)
        });
        match peeked {
            Ok(0) => return Err(Code::HelperOffline),
            Ok(n) => match opening(&head[..n]) {
                Opening::Short if n < head.len() => {
                    // Fewer bytes than the prefix: the rest is on its way.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    if Instant::now() >= until {
                        return Err(Code::HelperTimeout);
                    }
                }
                found => return Ok(found),
            },
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(Code::HelperOffline),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlLine {
    cmd: String,
    /// The state directory the asker means, when it says so.
    #[serde(default)]
    state: Option<String>,
}

/// The refusal of a line for another state directory's daemon, which says whose this one is.
fn not_ours(line: &ControlLine, own: Option<&str>) -> Option<serde_json::Value> {
    let asked = line.state.as_deref()?;
    (own != Some(asked)).then(|| {
        tracing::warn!("a command for another state directory's daemon: refused");
        serde_json::json!({ "ok": false, "code": Code::HelperOffline, "state": own })
    })
}

async fn control_line(
    stream: UnixStream,
    control: &dyn ControlPlane,
    inside: bool,
) -> Result<(), Code> {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let mut lines = bma_shim::LineReader::with_max(&mut read, MAX_LINE);
    let line = tokio::time::timeout(HELLO_WINDOW, lines.next())
        .await
        .map_err(|_| Code::HelperTimeout)?;
    let Ok(Some(bma_shim::Line::Text(text))) = line else {
        return Err(Code::HelperUnsupported);
    };
    let line = serde_json::from_slice::<ControlLine>(&text).ok();
    let own = line.as_ref().and_then(|line| {
        not_ours(line, control.state()).or_else(|| peer_answer(&line.cmd, inside))
    });
    let answered_here = own.is_some();
    let answer = match (&line, own) {
        (_, Some(answer)) => answer,
        (Some(line), None) => match control.answer_async(&line.cmd) {
            Some(work) => work.await,
            None => control.answer(&line.cmd),
        },
        (None, None) => serde_json::json!({ "ok": false, "code": Code::HelperUnsupported }),
    };
    // What the daemon answered itself has no after-effect.
    let line = line.filter(|_| !answered_here);
    let text = format!("{answer}\n");
    let written = write.write_all(text.as_bytes()).await;
    let _ = write.shutdown().await;
    if let Some(line) = line {
        control.after(&line.cmd);
    }
    written.map_err(|_| Code::HelperOffline)
}
