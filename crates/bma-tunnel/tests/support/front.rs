//! A port of the test's own, in front of an app that is started again. The client keeps one address,
//! and an app that had to come back on the port it left could find it taken by another process.

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use bma_tunnel::LinkUrl;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::App;

const NOBODY: u16 = 0;

/// The helpers' link on a port of this machine.
pub fn link_to(port: u16) -> LinkUrl {
    LinkUrl::parse(&format!("ws://127.0.0.1:{port}/helpers/link")).unwrap()
}

/// Passes every connection on to the app behind it. With none there, it closes the connection.
pub struct Front {
    port: u16,
    behind: Arc<AtomicU16>,
    task: JoinHandle<()>,
}

impl Front {
    pub async fn of(app: &App) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let behind = Arc::new(AtomicU16::new(app.port));
        let now = Arc::clone(&behind);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let to = now.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if to == NOBODY {
                        return;
                    }
                    if let Ok(mut app) = TcpStream::connect(("127.0.0.1", to)).await {
                        // An app that is killed ends it with an error, which is the point.
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut app).await;
                    }
                });
            }
        });
        Self { port, behind, task }
    }

    /// The app is about to go: its port is anybody's from then on.
    pub fn close(&self) {
        self.behind.store(NOBODY, Ordering::SeqCst);
    }

    pub fn open(&self, app: &App) {
        self.behind.store(app.port, Ordering::SeqCst);
    }

    pub fn link(&self) -> LinkUrl {
        link_to(self.port)
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.task.abort();
    }
}
