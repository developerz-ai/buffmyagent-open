//! A plain HTTP/1.1 client for one thing: calling the sidecar under test on its loopback port,
//! as the app does. Raw tokio, one request per connection; the raw answer is kept for the scan.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One answer: the status, the body, and every byte as received.
#[derive(Clone, Debug)]
pub struct Answer {
    /// The status code; 0 when the answer had no status line.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
    /// Head and body as received.
    pub raw: Vec<u8>,
}

/// Sends `method path` to `addr` with `bearer` and a JSON `body`, and reads the whole answer.
///
/// # Errors
///
/// When the connection fails.
pub async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> io::Result<Answer> {
    let mut tcp = TcpStream::connect(addr).await?;
    let auth = bearer
        .map(|token| format!("authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n{auth}\
         content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(&[head.as_bytes(), body].concat()).await?;
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |at| at + 4);
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(&raw[split..])
    } else {
        raw[split..].to_vec()
    };
    Ok(Answer { status, body, raw })
}

pub(crate) fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line]).trim(), 16);
        let Ok(size @ 1..) = size else { break };
        let Some(chunk) = rest.get(line + 2..line + 2 + size) else {
            break;
        };
        out.extend_from_slice(chunk);
        rest = rest.get(line + 4 + size..).unwrap_or_default();
    }
    out
}
