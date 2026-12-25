//! One open socket: read node frames, answer requests, beat, send paced frames, until it ends.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use futures_util::{FutureExt, SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::backoff::Ended;
use crate::client::{Cancel, Handlers, MAX_IN_FLIGHT, Refusal, Shared, State};
use crate::dial::Socket;
use crate::wire::{DeviceFrame, MAX_FRAME_BYTES, NodeFrame, WIRE_VERSION, decode_node_frame};

/// Beat when nothing was sent for this share of the node's interval.
const BEAT_SHARE: f64 = 0.8;
/// Close codes this side sends: the framework's `versionSkew` and `drain`.
const CLOSE_VERSION_SKEW: u16 = 4000;
const CLOSE_DRAIN: u16 = 4002;

pub(crate) struct Session {
    shared: Arc<Shared>,
    handlers: Arc<dyn Handlers>,
    heartbeat: Option<Duration>,
    last_sent: Instant,
    in_flight: usize,
}

/// What one turn of the loop saw.
enum Event {
    Stop,
    Inbound(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
    Answered(String),
    Beat,
    Paced,
}

impl Session {
    pub(crate) fn new(shared: Arc<Shared>, handlers: Arc<dyn Handlers>) -> Self {
        Self {
            shared,
            handlers,
            heartbeat: None,
            last_sent: Instant::now(),
            in_flight: 0,
        }
    }

    pub(crate) async fn run(mut self, socket: Socket) -> Ended {
        let (mut sink, mut stream) = socket.split();
        let (answers, mut answered) = mpsc::channel::<String>(MAX_IN_FLIGHT);
        let (cancel, cancelled) = watch::channel(false);
        let mut stop = self.shared.stop.subscribe();
        let ended = loop {
            let beat_at = self.beat_at();
            let event = tokio::select! {
                biased;
                _ = stop.wait_for(|stopped| *stopped) => Event::Stop,
                message = stream.next() => Event::Inbound(message),
                Some(text) = answered.recv() => Event::Answered(text),
                () = sleep_until(beat_at) => Event::Beat,
                () = paced(&self.shared), if self.heartbeat.is_some() => Event::Paced,
            };
            let out = match event {
                Event::Stop => {
                    let _ = sink.send(close(1000, "stopped")).await;
                    break Ended::Network;
                }
                Event::Inbound(None | Some(Err(_))) => break Ended::Network,
                Event::Inbound(Some(Ok(message))) => {
                    match self.receive(message, &answers, &cancelled) {
                        Ok(reply) => reply,
                        Err((ended, goodbye)) => {
                            if let Some(goodbye) = goodbye {
                                let _ = sink.send(goodbye).await;
                            }
                            break ended;
                        }
                    }
                }
                Event::Answered(text) => {
                    self.in_flight = self.in_flight.saturating_sub(1);
                    Some(text)
                }
                Event::Beat => Some(DeviceFrame::Beat.encode()),
                Event::Paced => self.shared.pacer().next(Instant::now()),
            };
            if let Some(text) = out {
                if sink.send(Message::text(text)).await.is_err() {
                    break Ended::Network;
                }
                self.last_sent = Instant::now();
            }
        };
        cancel.send_replace(true);
        self.shared.pacer().clear();
        ended
    }

    /// When the next beat is due, or never before `hello` and while muted.
    fn beat_at(&self) -> Option<Instant> {
        let every = self.heartbeat?;
        if self.shared.beats_muted.load(Ordering::Relaxed) {
            return None;
        }
        Some(self.last_sent + every.mul_f64(BEAT_SHARE))
    }

    /// One message from the node: what to send back now, or why the socket ends.
    #[allow(clippy::type_complexity)]
    fn receive(
        &mut self,
        message: Message,
        answers: &mpsc::Sender<String>,
        cancelled: &watch::Receiver<bool>,
    ) -> Result<Option<String>, (Ended, Option<Message>)> {
        let text = match message {
            Message::Text(text) => text,
            Message::Close(frame) => {
                return Err((
                    frame.map_or(Ended::Network, |f| Ended::Closed {
                        code: f.code.into(),
                        reason: f.reason.to_string(),
                    }),
                    None,
                ));
            }
            Message::Binary(_) => {
                self.shared.dropped_in.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => return Ok(None),
        };
        let Some(frame) = decode_node_frame(text.as_str()) else {
            self.shared.dropped_in.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        match frame {
            NodeFrame::Hello { v, .. } if v > WIRE_VERSION => Err((
                Ended::WireVersion,
                Some(close(CLOSE_VERSION_SKEW, "X_DEVICE_WIRE_VERSION")),
            )),
            NodeFrame::Hello {
                heartbeat_ms,
                max_frame_bytes,
                ..
            } => {
                self.heartbeat = Some(Duration::from_millis(heartbeat_ms));
                let max = max_frame_bytes.min(MAX_FRAME_BYTES);
                self.shared.max_frame.store(max, Ordering::Relaxed);
                self.shared.state.send_replace(State::Online {
                    since: SystemTime::now(),
                });
                Ok(None)
            }
            NodeFrame::Request { id, frame } => Ok(self.start(id, frame, answers, cancelled)),
            NodeFrame::Frame { frame } => {
                self.handlers.on_frame(frame);
                Ok(None)
            }
            NodeFrame::Error { code } => {
                tracing::warn!(code = code.as_str(), "the node refused a frame");
                Ok(None)
            }
            NodeFrame::Reconnect { after_ms, .. } => Err((
                Ended::Reconnect { after_ms },
                Some(close(CLOSE_DRAIN, "reconnect")),
            )),
        }
    }

    /// Starts one request, or answers it at once when `MAX_IN_FLIGHT` are running.
    fn start(
        &mut self,
        id: String,
        frame: Value,
        answers: &mpsc::Sender<String>,
        cancelled: &watch::Receiver<bool>,
    ) -> Option<String> {
        if self.in_flight >= MAX_IN_FLIGHT {
            let busy = self.handlers.refusal(&frame, Refusal::Busy);
            return Some(DeviceFrame::Response { id, frame: busy }.encode());
        }
        self.in_flight += 1;
        let handlers = Arc::clone(&self.handlers);
        let shared = Arc::clone(&self.shared);
        let answers = answers.clone();
        let cancel = Cancel::new(cancelled.clone());
        tokio::spawn(async move {
            let request = frame.clone();
            // Not in the helper: a handler takes locks, so there a panic ends the process
            // (`bma_types::contain`). This answers in a host that has no such hook.
            let work = async { handlers.on_request(frame, cancel).await };
            let body = match AssertUnwindSafe(work).catch_unwind().await {
                Ok(body) => body,
                Err(_) => handlers.refusal(&request, Refusal::Failed),
            };
            let max = shared.max_frame.load(Ordering::Relaxed);
            let text = response(&id, body, max).unwrap_or_else(|| {
                response(&id, handlers.refusal(&request, Refusal::TooLarge), max)
                    .unwrap_or_default()
            });
            // The session may be gone: its caller was already told offline by the node.
            let _ = answers.send(text).await;
        });
        None
    }
}

/// A `response` frame, or `None` when it is larger than `max`.
fn response(id: &str, frame: Value, max: usize) -> Option<String> {
    let text = DeviceFrame::Response {
        id: id.to_owned(),
        frame,
    }
    .encode();
    (text.len() <= max).then_some(text)
}

fn close(code: u16, reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::from(code),
        reason: reason.into(),
    }))
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

/// Resolves when a paced frame may leave now.
async fn paced(shared: &Shared) {
    loop {
        let wait = shared.pacer().wait(Instant::now());
        match wait {
            Some(wait) if wait.is_zero() => return,
            Some(wait) => tokio::time::sleep(wait).await,
            None => shared.wake.notified().await,
        }
    }
}
