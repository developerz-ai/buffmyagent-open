//! A database login goes only to the server it was sealed for: with a row that names another one,
//! no socket is opened there. Two real listeners on loopback play the servers, on the helper's
//! profile, and speak just enough of Postgres to be handed the password in cleartext, so the one
//! the login is sealed for shows what the other would have been given.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod sql_support;

use std::sync::{Arc, Mutex};

use serde_json::json;
use sql_support::{Login, PASSWORD, assert_no_password, code, helper, request, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A server that asks whoever connects for the password: everything it was sent, by connection.
struct Server {
    port: u16,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let at = {
                    let mut all = seen.lock().unwrap();
                    all.push(Vec::new());
                    all.len() - 1
                };
                let bytes = asked(tcp).await.unwrap_or_default();
                seen.lock().unwrap()[at] = bytes;
            }
        });
        Self { port, got }
    }

    fn connections(&self) -> usize {
        self.got.lock().unwrap().len()
    }

    fn was_given_the_password(&self) -> bool {
        let got = self.got.lock().unwrap();
        got.iter().any(|bytes| {
            bytes
                .windows(PASSWORD.len())
                .any(|window| window == PASSWORD.as_bytes())
        })
    }
}

/// `N` to the request for TLS, `AuthenticationCleartextPassword` to the startup message, and the
/// answer to that. Then the connection is closed.
async fn asked(mut tcp: TcpStream) -> std::io::Result<Vec<u8>> {
    let mut ssl_request = [0u8; 8];
    tcp.read_exact(&mut ssl_request).await?;
    tcp.write_all(b"N").await?;
    let length = tcp.read_u32().await? as usize;
    let mut startup = vec![0u8; length.saturating_sub(4)];
    tcp.read_exact(&mut startup).await?;
    tcp.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]).await?;
    let _password_message = tcp.read_u8().await?;
    let length = tcp.read_u32().await? as usize;
    let mut password = vec![0u8; length.saturating_sub(4)];
    tcp.read_exact(&mut password).await?;
    Ok(password)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_is_sent_to_no_server_but_the_one_it_is_sealed_for() {
    let (ours, other) = (Server::start().await, Server::start().await);
    let login = Login {
        host: "127.0.0.1",
        port: ours.port,
        database: "app",
        user: "app",
    };
    let sealed = request("postgres", "read", &login, "SELECT 1", json!([]), json!({}));
    let executor = helper();
    let (mismatch, unbound) = ("X_SECRET_BINDING_MISMATCH", "X_HOST_NOT_BOUND");
    for (hosts, ports, refused) in [
        (json!(["127.0.0.1"]), json!([other.port]), unbound),
        (json!(["localhost"]), json!([other.port]), mismatch),
        (json!(["[::1]"]), json!([other.port]), mismatch),
        (
            json!(["127.0.0.1"]),
            json!([ours.port, other.port]),
            mismatch,
        ),
        (
            json!(["127.0.0.1"]),
            json!([other.port, ours.port]),
            mismatch,
        ),
    ] {
        let mut call = sealed.clone();
        call["id"] = json!(sql_support::ulid());
        call["connection"]["hosts"] = hosts.clone();
        call["connection"]["ports"] = ports.clone();
        let result = run(&executor, &call).await;
        // What the servers got first: a refusal by another name must not hide a connection.
        assert_eq!(other.connections(), 0, "{hosts} {ports}: {result:?}");
        assert_eq!(ours.connections(), 0, "{hosts} {ports}: {result:?}");
        assert_no_password(&result);
        assert_eq!(code(&result), Some(refused), "{hosts} {ports}: {result:?}");
    }
    // The row as sealed: this server is asked, and given the password. So the other would be.
    let result = run(&executor, &sealed).await;
    assert_no_password(&result);
    assert!(ours.was_given_the_password(), "{result:?}");
    assert_eq!(other.connections(), 0);
}
