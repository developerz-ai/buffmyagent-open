//! Reading requests off a connection, every byte kept, and writing the scripted answer.

use std::sync::PoisonError;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{Request, Seen};

/// Serves requests until the connection ends. Bytes that never form a request are kept too.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, seen: &Seen) {
    while let Some(request) = read_request(&mut stream, seen).await {
        seen.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        let script = seen
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for chunk in script(&request) {
            if stream.write_all(&chunk).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if request
            .header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

async fn take<S: AsyncRead + Unpin>(stream: &mut S, seen: &Seen, buf: &mut [u8]) -> Option<usize> {
    let read = stream.read(buf).await.ok().filter(|read| *read > 0)?;
    seen.bytes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend_from_slice(&buf[..read]);
    Some(read)
}

/// Reads up to and including `end`, a byte at a time.
async fn until<S: AsyncRead + Unpin>(stream: &mut S, seen: &Seen, end: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut byte) = (Vec::new(), [0u8; 1]);
    while !out.ends_with(end) {
        take(stream, seen, &mut byte).await?;
        out.push(byte[0]);
    }
    Some(out)
}

async fn exactly<S: AsyncRead + Unpin>(stream: &mut S, seen: &Seen, len: usize) -> Option<Vec<u8>> {
    let (mut out, mut buf) = (Vec::with_capacity(len.min(1 << 20)), vec![0u8; 16 * 1024]);
    while out.len() < len {
        let want = (len - out.len()).min(buf.len());
        let read = take(stream, seen, &mut buf[..want]).await?;
        out.extend_from_slice(&buf[..read]);
    }
    Some(out)
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S, seen: &Seen) -> Option<Request> {
    let head = String::from_utf8_lossy(&until(stream, seen, b"\r\n\r\n").await?).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (
        first.next()?.to_owned(),
        first.next().unwrap_or_default().to_owned(),
    );
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let named = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    let body = if named("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let mut body = Vec::new();
        loop {
            let line = until(stream, seen, b"\r\n").await?;
            let size = String::from_utf8_lossy(&line);
            let size = usize::from_str_radix(size.trim().split(';').next()?, 16).ok()?;
            body.extend(exactly(stream, seen, size).await?);
            until(stream, seen, b"\r\n").await?;
            if size == 0 {
                break body;
            }
        }
    } else {
        let length = named("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        exactly(stream, seen, length).await?
    };
    Some(Request {
        method,
        target,
        headers,
        body,
        head,
    })
}
