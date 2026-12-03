//! HTTP `CONNECT` (RFC 9110, 9.3.6): one request to the proxy naming the target, one response
//! head read byte by byte so nothing of the tunnel is consumed. A 2xx opens the tunnel; any other
//! status is [`Code::HostProxyRefused`]. The proxy's status text, headers and body are never
//! kept: they may echo the login.

use bma_types::Code;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::login::Login;
use crate::url::BoundUrl;

/// The longest response head read from a proxy.
pub const MAX_HEAD_BYTES: usize = 8 * 1024;

/// Sends `CONNECT <host>:<port>` and reads the answer. The target travels as a name.
pub(crate) async fn open<S>(
    mut stream: S,
    target: &BoundUrl,
    login: Option<&Login<'_>>,
) -> Result<S, Code>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = format!("{}:{}", target.host(), target.port());
    let mut request = Zeroizing::new(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes(),
    );
    if let Some(login) = login {
        request.extend_from_slice(&login.connect_header());
    }
    request.extend_from_slice(b"\r\n");
    let lost = |_| Code::HostProxyUnreachable;
    stream.write_all(&request).await.map_err(lost)?;
    stream.flush().await.map_err(lost)?;
    let head = read_head(&mut stream).await?;
    if is_success(&head) {
        Ok(stream)
    } else {
        Err(Code::HostProxyRefused)
    }
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Zeroizing<Vec<u8>>, Code> {
    let mut head = Zeroizing::new(Vec::with_capacity(256));
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == MAX_HEAD_BYTES {
            return Err(Code::HostProxyRefused);
        }
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|_| Code::HostProxyUnreachable)?;
        if read == 0 {
            return Err(Code::HostProxyUnreachable);
        }
        head.push(byte[0]);
    }
    Ok(head)
}

/// `HTTP/1.x 2xx` on the status line.
fn is_success(head: &[u8]) -> bool {
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|b| *b == b' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    (version == b"HTTP/1.1" || version == b"HTTP/1.0")
        && status.len() == 3
        && status.first() == Some(&b'2')
        && status.iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::is_success;

    #[test]
    fn only_a_2xx_opens_the_tunnel() {
        assert!(is_success(b"HTTP/1.1 200 Connection established\r\n\r\n"));
        assert!(is_success(b"HTTP/1.0 200\r\n\r\n"));
        for head in [
            &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
            b"HTTP/1.1 403 Forbidden\r\n\r\n",
            b"HTTP/1.1 2000 x\r\n\r\n",
            b"HTTP/2 200\r\n\r\n",
            b"SSH-2.0\r\n\r\n",
        ] {
            assert!(!is_success(head));
        }
    }
}
