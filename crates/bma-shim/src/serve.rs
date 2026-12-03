//! [`serve`]: the stdio loop. Reads capped lines, answers each message on its own task so a long
//! tool call does not hold up a `ping`, and writes every answer as one line through one writer.
//! The output carries protocol lines only: logs go through `tracing`, which the binary sends to
//! stderr (slice step 1).

use std::sync::Arc;

use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};

use crate::forward::{Forwarder, Reply};
use crate::line::{Line, LineReader, MAX_LINE};
use crate::rpc::{self, Message, Unreadable, codes};

/// Messages answered at once. Past it, reading waits.
pub const MAX_IN_FLIGHT: usize = 32;

/// How [`serve`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// The client closed its side.
    Closed,
    /// Signed out: the first tool call was answered with the instruction (slice step 5).
    SignedOut,
}

/// Serves `input` to `output` until the client closes it.
pub async fn serve<R, W>(input: R, output: W, forwarder: Arc<Forwarder>) -> std::io::Result<Ended>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (lines, mut queue) = mpsc::channel::<(String, bool)>(MAX_IN_FLIGHT);
    let mut writer = tokio::spawn(async move {
        let mut output = output;
        while let Some((line, last)) = queue.recv().await {
            output.write_all(line.as_bytes()).await?;
            output.write_all(b"\n").await?;
            output.flush().await?;
            if last {
                return Ok(Ended::SignedOut);
            }
        }
        Ok::<_, std::io::Error>(Ended::Closed)
    });
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let mut reader = LineReader::new(input);
    loop {
        let line = tokio::select! {
            line = reader.next() => line?,
            // The writer ends early only on the signed-out exit, or when the client went away.
            ended = &mut writer => return ended.map_err(std::io::Error::other)?,
        };
        let Some(line) = line else { break };
        let line = match line {
            Line::TooLong => {
                tracing::warn!(limit = MAX_LINE, "line over the cap, dropped");
                let message = format!("a message may be at most {MAX_LINE} bytes");
                let answer = rpc::error_line(
                    None,
                    codes::INVALID_REQUEST,
                    &message,
                    Some(bma_types::Code::HelperFrameTooLarge),
                );
                let _ = lines.send((answer, false)).await;
                continue;
            }
            Line::Text(text) if text.iter().all(u8::is_ascii_whitespace) => continue,
            Line::Text(text) => text,
        };
        let message = match rpc::classify(&line) {
            Ok(message) => message,
            Err(unreadable) => {
                let (code, text) = match unreadable {
                    Unreadable::NotJson => (codes::PARSE_ERROR, "the line is not JSON"),
                    Unreadable::NotJsonRpc => {
                        (codes::INVALID_REQUEST, "the line is not a JSON-RPC message")
                    }
                };
                let _ = lines
                    .send((rpc::error_line(None, code, text, None), false))
                    .await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().acquire_owned().await else {
            break;
        };
        let (forwarder, lines) = (forwarder.clone(), lines.clone());
        tokio::spawn(async move {
            let reply = match &message {
                Message::Request(request) => forwarder.request(line, request).await,
                Message::Notification { method } => forwarder.one_way(line, Some(method)).await,
                Message::Response => forwarder.one_way(line, None).await,
            };
            match reply {
                Reply::Line(text) => {
                    let _ = lines.send((text, false)).await;
                }
                Reply::LineThenExit(text) => {
                    let _ = lines.send((text, true)).await;
                }
                Reply::Nothing => {}
            }
            drop(slot);
        });
    }
    // Wait for answers in flight, then close the writer.
    tokio::select! {
        _all = slots.acquire_many(MAX_IN_FLIGHT as u32) => {}
        ended = &mut writer => return ended.map_err(std::io::Error::other)?,
    }
    drop(lines);
    writer.await.map_err(std::io::Error::other)?
}
