//! The fake cloud's device socket: a node written here, plain `ws://` on loopback, speaking the
//! framework's device wire the way `crates/bma-tunnel/tests/fake_node.rs` does.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

pub struct Node {
    listener: TcpListener,
    pub link: String,
}

/// One helper's socket, accepted.
pub struct Device {
    ws: WebSocketStream<TcpStream>,
    /// The bearer the helper dialled with.
    pub bearer: String,
    /// Frames the helper sent on its own (`hello`, `status`), in order.
    pub frames: Vec<Value>,
    next: u64,
}

impl Node {
    pub async fn listen() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self {
            listener,
            link: format!("ws://127.0.0.1:{port}/helpers/link"),
        }
    }

    /// Accepts the next helper and says hello to it.
    pub async fn accept(&self) -> Device {
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(30), self.listener.accept())
            .await
            .expect("the helper did not dial within 30 s")
            .unwrap();
        let seen = Arc::new(Mutex::new(String::new()));
        let record = Arc::clone(&seen);
        let ws = tokio_tungstenite::accept_hdr_async(
            tcp,
            move |request: &Request, response: Response| {
                let bearer = request
                    .headers()
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .unwrap_or_default();
                *record.lock().unwrap() = bearer.to_owned();
                Ok(response)
            },
        )
        .await
        .unwrap();
        let mut device = Device {
            ws,
            bearer: seen.lock().unwrap().clone(),
            frames: Vec::new(),
            next: 0,
        };
        let hello =
            json!({ "type": "hello", "v": 1, "heartbeatMs": 15_000, "maxFrameBytes": 262_144 });
        device
            .ws
            .send(Message::text(hello.to_string()))
            .await
            .unwrap();
        device
    }
}

/// A node request envelope.
pub fn envelope(t: &str, body: Value) -> Value {
    json!({ "p": "bma.helper", "v": 1, "t": t, "body": body })
}

impl Device {
    async fn read(&mut self) -> Value {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(60), self.ws.next())
                .await
                .expect("the helper said nothing for 60 s")
                .expect("the socket closed")
                .unwrap();
            match message {
                Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
                Message::Close(_) => panic!("the helper closed the socket"),
                _ => {}
            }
        }
    }

    /// Sends `frame` as a request and waits for its response, keeping frames that pass by.
    pub async fn request(&mut self, frame: Value) -> Value {
        self.next += 1;
        let id = format!("q{}", self.next);
        let wire = json!({ "type": "request", "id": id, "frame": frame });
        self.ws.send(Message::text(wire.to_string())).await.unwrap();
        loop {
            let got = self.read().await;
            match got["type"].as_str() {
                Some("response") if got["id"] == id.as_str() => return got["frame"].clone(),
                Some("frame") => self.frames.push(got["frame"].clone()),
                _ => {}
            }
        }
    }

    /// Waits for the helper's own frame of type `t`.
    pub async fn frame(&mut self, t: &str) -> Value {
        if let Some(at) = self.frames.iter().position(|f| f["t"] == t) {
            return self.frames.remove(at);
        }
        loop {
            let got = self.read().await;
            if got["type"] == "frame" {
                if got["frame"]["t"] == t {
                    return got["frame"].clone();
                }
                self.frames.push(got["frame"].clone());
            }
        }
    }

    /// Sends a node push (`hello.result`).
    pub async fn push(&mut self, frame: Value) {
        let wire = json!({ "type": "frame", "frame": frame });
        self.ws.send(Message::text(wire.to_string())).await.unwrap();
    }
}
