//! Shared by the tunnel's socket tests: the conformance app as a child process, a tiny HTTP
//! client for its control routes, and handlers that record what they saw.

// Test support, outside any `#[test]` function: a failure here is a failed test, so the lints
// that keep `unwrap` and `panic` out of library code do not apply.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bma_tunnel::{
    Cancel, Config, Handlers, LinkUrl, Refusal, State, Tokens, Tunnel, TunnelHandle, default_tls,
};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

pub fn app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/app")
}

/// `bun install --frozen-lockfile` once per test binary, so `cargo test` needs nothing first.
fn installed() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let status = std::process::Command::new("bun")
            .args(["install", "--frozen-lockfile", "--silent"])
            .current_dir(app_dir())
            .status()
            .expect("bun is required for the conformance tests: run bin/setup");
        assert!(
            status.success(),
            "bun install failed in tests/conformance/app"
        );
    });
}

/// The running app's control routes. `Copy`, so a spawned task can call it.
#[derive(Clone, Copy, Debug)]
pub struct Control {
    pub port: u16,
}

pub struct App {
    control: Control,
    child: Child,
}

impl std::ops::Deref for App {
    type Target = Control;
    fn deref(&self) -> &Control {
        &self.control
    }
}

pub fn ensure_installed() {
    installed();
}

impl App {
    /// Starts the app on `port` (0: any free one) and waits for it to say it listens.
    pub async fn start(port: u16, heartbeat_ms: u64) -> Self {
        installed();
        let mut child = Command::new("bun")
            .arg("server.ts")
            .current_dir(app_dir())
            .env("PORT", port.to_string())
            .env("HEARTBEAT_MS", heartbeat_ms.to_string())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("bun server.ts");
        let stdout = child.stdout.take().unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(20),
            BufReader::new(stdout).read_line(&mut line),
        )
        .await
        .expect("the app did not start within 20 s")
        .unwrap();
        let port = line
            .trim()
            .strip_prefix("listening ")
            .unwrap()
            .parse()
            .unwrap();
        Self {
            control: Control { port },
            child,
        }
    }

    pub async fn kill(mut self) {
        self.child.kill().await.unwrap();
    }
}

impl Control {
    /// One control call. Plain HTTP/1.1 by hand: the workspace has no HTTP client to spare.
    pub async fn call(&self, method: &str, path: &str, body: &Value) -> Value {
        // No body for a call without one: the app answers a `GET` without reading a body, and
        // closing over unread bytes resets the connection, which can lose the answer (macOS).
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let mut tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        tcp.write_all(head.as_bytes()).await.unwrap();
        tcp.write_all(body.as_bytes()).await.unwrap();
        let mut reply = String::new();
        tcp.read_to_string(&mut reply).await.unwrap();
        let (_, json) = reply.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(json).unwrap()
    }

    pub async fn request(&self, device: &str, frame: Value) -> Value {
        self.call(
            "POST",
            "/control/request",
            &json!({ "deviceId": device, "frame": frame }),
        )
        .await
    }

    pub async fn stats(&self) -> Value {
        self.call("GET", "/control/stats", &Value::Null).await
    }

    pub fn link(&self) -> LinkUrl {
        LinkUrl::parse(&format!("ws://127.0.0.1:{}/helpers/link", self.port)).unwrap()
    }
}

/// A fixed token; counts the asks that wanted a fresh one.
pub struct FixedToken {
    pub token: String,
    pub fresh_asks: AtomicUsize,
}

impl Tokens for FixedToken {
    fn token(&self, fresh: bool) -> BoxFuture<'static, Option<SecretString>> {
        if fresh {
            self.fresh_asks.fetch_add(1, Ordering::Relaxed);
        }
        let token = SecretString::from(self.token.clone());
        Box::pin(async move { Some(token) })
    }
}

/// Echoes a request back. `{"hold":true}` waits until its socket is gone; `{"panic":true}` panics;
/// `{"big":n}` answers `n` bytes. Frames pushed by the node go to `frames`.
pub struct Echo {
    pub frames: mpsc::UnboundedSender<Value>,
    pub held: Mutex<Vec<Cancel>>,
}

impl Handlers for Echo {
    fn on_request(&self, frame: Value, mut cancel: Cancel) -> BoxFuture<'static, Value> {
        if frame["panic"] == json!(true) {
            panic!("a handler bug");
        }
        if let Some(n) = frame["big"].as_u64() {
            return Box::pin(async move { json!({ "pad": "a".repeat(n as usize) }) });
        }
        if frame["hold"] == json!(true) {
            self.held.lock().unwrap().push(cancel.clone());
            return Box::pin(async move {
                cancel.cancelled().await;
                json!({ "cancelled": true })
            });
        }
        Box::pin(async move { json!({ "echo": frame }) })
    }

    fn on_frame(&self, frame: Value) {
        let _ = self.frames.send(frame);
    }

    fn refusal(&self, _request: &Value, why: Refusal) -> Value {
        let code = match why {
            Refusal::Busy => "X_HELPER_BUSY",
            Refusal::Failed => "failed",
            Refusal::TooLarge => "X_HELPER_FRAME_TOO_LARGE",
        };
        json!({ "ok": false, "code": code })
    }
}

pub struct Device {
    pub handle: TunnelHandle,
    pub frames: mpsc::UnboundedReceiver<Value>,
    pub echo: Arc<Echo>,
    pub tokens: Arc<FixedToken>,
}

pub fn connect(link: LinkUrl, token: &str) -> Device {
    let (tx, frames) = mpsc::unbounded_channel();
    let echo = Arc::new(Echo {
        frames: tx,
        held: Mutex::new(Vec::new()),
    });
    let tokens = Arc::new(FixedToken {
        token: token.into(),
        fresh_asks: AtomicUsize::new(0),
    });
    let config = Config::new(link, default_tls().unwrap());
    let handle = Tunnel::connect(config, tokens.clone(), echo.clone());
    Device {
        handle,
        frames,
        echo,
        tokens,
    }
}

/// Waits, by the tunnel's own state notifications, until `pred` holds.
pub async fn until(
    handle: &TunnelHandle,
    within: Duration,
    pred: impl FnMut(&State) -> bool,
) -> State {
    let mut states = handle.watch();
    let state = tokio::time::timeout(within, states.wait_for(pred))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "state not reached within {within:?}; last {:?}",
                handle.state()
            )
        })
        .unwrap();
    *state
}

pub fn online(state: &State) -> bool {
    matches!(state, State::Online { .. })
}

// A node written in the test, for `fake_node.rs`.

pub async fn listen() -> (TcpListener, LinkUrl) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        listener,
        LinkUrl::parse(&format!("ws://127.0.0.1:{port}/helpers/link")).unwrap(),
    )
}

pub async fn accept(
    listener: &TcpListener,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let (tcp, _) = listener.accept().await.unwrap();
    tokio_tungstenite::accept_async(tcp).await.unwrap()
}

/// The next text frame, as JSON.
pub async fn next_json(
    node: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), node.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
            Message::Close(_) => panic!("closed"),
            _ => {}
        }
    }
}

/// An envelope of `size` serialized bytes, padded in its body (`bma-proto`'s inline rule).
pub fn envelope_of(size: usize) -> serde_json::Value {
    let base = bma_proto::Envelope::new("ping", &json!({ "pad": "" })).unwrap();
    let overhead = serde_json::to_string(&base).unwrap().len();
    let padded =
        bma_proto::Envelope::new("ping", &json!({ "pad": "a".repeat(size - overhead) })).unwrap();
    serde_json::to_value(padded).unwrap()
}
