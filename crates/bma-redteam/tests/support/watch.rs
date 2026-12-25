//! How an attack proves the helper opened no socket: a listener that counts every accept, and
//! the daemon's own TCP sockets read from `/proc` (Linux), not from what the daemon believes.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;

/// A listener on loopback that accepts, counts and drops every connection.
pub struct Counter {
    pub addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Counter {
    pub async fn start() -> Self {
        Self::start_on("127.0.0.1").await
    }

    /// A counter on another loopback address (`127.0.0.2` stands for a second private host).
    pub async fn start_on(ip: &str) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A port that refuses every connection: bound and never listening. It is held until this is
/// dropped, so no other process can take it meanwhile.
pub struct DeadPort(TcpSocket);

impl DeadPort {
    pub fn hold() -> Self {
        let held = TcpSocket::new_v4().unwrap();
        held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        Self(held)
    }

    pub fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }
}

/// The socket inodes `pid` holds open.
fn inodes(pid: u32) -> HashSet<String> {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return HashSet::new();
    };
    entries
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            let text = target.to_string_lossy().into_owned();
            text.strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(str::to_owned)
        })
        .collect()
}

/// The daemon's TCP sockets whose remote port is `port`, in any state, from `/proc/<pid>/net`.
/// Linux only; elsewhere 0 (the accept counter still holds).
pub fn sockets_to(pid: u32, port: u16) -> usize {
    let mine = inodes(pid);
    let wanted = format!(":{port:04X}");
    ["tcp", "tcp6"]
        .iter()
        .map(|table| {
            let text =
                std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
            text.lines()
                .skip(1)
                .filter(|line| {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    fields.len() > 9 && fields[2].ends_with(&wanted) && mine.contains(fields[9])
                })
                .count()
        })
        .sum()
}

/// True when the daemon holds any socket at all: the `/proc` read sees something.
pub fn holds_sockets(pid: u32) -> bool {
    !inodes(pid).is_empty()
}
