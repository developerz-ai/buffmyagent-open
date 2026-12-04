//! Which connections a [`Recording`](crate::recording::Recording) receives came through a proxy's tunnel.
//!
//! A tunnel dials from `127.0.0.1` like the executor does: macOS's loopback has no second address
//! to dial from. So each tunnel binds its local port first and registers it here before it
//! connects, and leaves the register only when the tunnel ends: while it is listed the port is
//! held, so no direct connection can share it and be counted as tunnelled.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, MutexGuard};

use tokio::net::{TcpSocket, TcpStream};

static OPEN: Mutex<Option<HashSet<SocketAddr>>> = Mutex::new(None);

fn open() -> MutexGuard<'static, Option<HashSet<SocketAddr>>> {
    match OPEN.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Whether `peer` is the local end of a tunnel open now.
#[must_use]
pub fn is_tunnel(peer: SocketAddr) -> bool {
    open().as_ref().is_some_and(|set| set.contains(&peer))
}

/// A tunnel's registered source; it leaves the register when dropped.
pub(crate) struct Registered(SocketAddr);

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(set) = open().as_mut() {
            set.remove(&self.0);
        }
    }
}

/// Dials `addr` from a loopback port registered as a tunnel's before the connection is made.
/// Keep the [`Registered`] for as long as the tunnel lives.
pub(crate) async fn dial(addr: SocketAddr) -> io::Result<(TcpStream, Registered)> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let local = socket.local_addr()?;
    open().get_or_insert_with(HashSet::new).insert(local);
    let registered = Registered(local);
    let stream = socket.connect(addr).await?;
    Ok((stream, registered))
}
