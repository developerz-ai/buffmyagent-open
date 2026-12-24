//! [`serve`]: the stdio loop. Reads capped lines, answers each message on its own task so a long
//! tool call does not hold up a `ping`, and writes every answer as one line through one writer.
//! The output carries protocol lines only: logs go through `tracing`, which the binary sends to
//! stderr (slice step 1).

use std::sync::Arc;

use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};

use tokio::sync::mpsc;
use tokio::task::JoinSet;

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

/// After the writer stops early, how long answers in flight may still finish before they are
/// dropped. (A refresh one of them started ends on its own task: `SignIn::settled`.)
pub const GRACE: Duration = Duration::from_secs(5);

type Written = std::io::Result<Ended>;

/// Serves `input` to `output` until the client closes it. Dropping the future drops every answer
/// still in flight: nothing it started outlives it.
pub async fn serve<R, W>(input: R, output: W, forwarder: Arc<Forwarder>) -> std::io::Result<Ended>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (lines, queue) = mpsc::channel::<(String, bool)>(MAX_IN_FLIGHT);
    let mut writer = JoinSet::new();
    writer.spawn(write_lines(output, queue));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut reader = LineReader::new(input);
    loop {
        let line = tokio::select! {
            line = reader.next() => match line {
                Ok(line) => line,
                Err(error) => {
                    // Let the answers in flight end before giving up.
                    let _ = stopped(None, tasks).await;
                    return Err(error);
                }
            },
            // The writer ends early only on the signed-out exit, or when the client went away.
            ended = writer.join_next() => return stopped(ended, tasks).await,
        };
        let Some(line) = line else { break };
        let Some(message) = message_of(line, &lines).await else {
            continue;
        };
        while tasks.len() >= MAX_IN_FLIGHT {
            tokio::select! {
                _ = tasks.join_next() => {}
                ended = writer.join_next() => return stopped(ended, tasks).await,
            }
        }
        while tasks.try_join_next().is_some() {}
        let (forwarder, lines) = (forwarder.clone(), lines.clone());
        tasks.spawn(async move {
            let (line, message) = message;
            let reply = match &message {
                Message::Request(request) => forwarder.request(line, request).await,
                Message::Notification { method } => forwarder.one_way(line, Some(method)).await,
                Message::Response => forwarder.one_way(line, None).await,
            };
            let _ = match reply {
                Reply::Line(text) => lines.send((text, false)).await,
                Reply::LineThenExit(text) => lines.send((text, true)).await,
                Reply::Nothing => Ok(()),
            };
        });
    }
    // The client closed its side: finish the answers in flight, then close the writer.
    loop {
        tokio::select! {
            next = tasks.join_next() => if next.is_none() { break },
            ended = writer.join_next() => return stopped(ended, tasks).await,
        }
    }
    drop(lines);
    let ended = writer.join_next().await;
    stopped(ended, tasks).await
}

/// One line read, as a message to answer; a line that is not one is answered here.
async fn message_of(
    line: Line,
    lines: &mpsc::Sender<(String, bool)>,
) -> Option<(Vec<u8>, Message)> {
    let refusal = match line {
        Line::TooLong => {
            tracing::warn!(limit = MAX_LINE, "line over the cap, dropped");
            let message = format!("a message may be at most {MAX_LINE} bytes");
            let refusal = Some(bma_types::Code::HelperFrameTooLarge);
            rpc::error_line(None, codes::INVALID_REQUEST, &message, refusal)
        }
        Line::Text(text) if text.iter().all(u8::is_ascii_whitespace) => return None,
        Line::Text(text) => match rpc::classify(&text) {
            Ok(message) => return Some((text, message)),
            Err(Unreadable::NotJson) => {
                rpc::error_line(None, codes::PARSE_ERROR, "the line is not JSON", None)
            }
            Err(Unreadable::NotJsonRpc) => rpc::error_line(
                None,
                codes::INVALID_REQUEST,
                "the line is not a JSON-RPC message",
                None,
            ),
        },
    };
    let _ = lines.send((refusal, false)).await;
    None
}

/// Writes each answer as exactly one line. JSON holds no raw CR or LF inside a string, so any in
/// an answer (an upstream that pretty-prints) is whitespace between tokens: it becomes a space.
async fn write_lines<W: AsyncWrite + Unpin>(
    mut output: W,
    mut queue: mpsc::Receiver<(String, bool)>,
) -> Written {
    while let Some((line, last)) = queue.recv().await {
        let line = if line.contains(['\n', '\r']) {
            line.replace(['\n', '\r'], " ")
        } else {
            line
        };
        output.write_all(line.as_bytes()).await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
        if last {
            return Ok(Ended::SignedOut);
        }
    }
    Ok(Ended::Closed)
}

/// The writer's outcome, after giving answers in flight [`GRACE`] to finish.
async fn stopped(
    ended: Option<Result<Written, tokio::task::JoinError>>,
    mut tasks: JoinSet<()>,
) -> Written {
    let _ = tokio::time::timeout(GRACE, async { while tasks.join_next().await.is_some() {} }).await;
    match ended {
        Some(Ok(written)) => written,
        Some(Err(error)) => Err(std::io::Error::other(error)),
        None => Ok(Ended::Closed),
    }
}
