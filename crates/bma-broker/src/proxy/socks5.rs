//! SOCKS5 (RFC 1928) with username/password (RFC 1929): `CONNECT` only, the target as address
//! type domain, or as an IP literal when the URL holds one. No `BIND`, no `UDP ASSOCIATE`. A
//! method or a reply other than the one asked for is [`Code::HostProxyRefused`].

use std::net::IpAddr;

use bma_types::Code;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::login::Login;
use crate::url::{BoundUrl, Host};

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const USER_PASS: u8 = 2;

/// Runs the handshake on `stream` and returns it as the tunnel to `target`.
pub(crate) async fn open<S>(
    mut stream: S,
    target: &BoundUrl,
    login: Option<&Login<'_>>,
) -> Result<S, Code>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let method = if login.is_some() { USER_PASS } else { NO_AUTH };
    send(&mut stream, &[VERSION, 1, method]).await?;
    let chosen = read::<_, 2>(&mut stream).await?;
    if chosen != [VERSION, method] {
        return Err(Code::HostProxyRefused);
    }
    if let Some(login) = login {
        send(&mut stream, &login.socks5_message()?).await?;
        if read::<_, 2>(&mut stream).await? != [1, 0] {
            return Err(Code::HostProxyRefused);
        }
    }
    send(&mut stream, &connect_request(target)?).await?;
    let reply = read::<_, 4>(&mut stream).await?;
    if reply[..3] != [VERSION, 0, 0] {
        return Err(Code::HostProxyRefused);
    }
    // The bound address the proxy reports: read and dropped.
    let skip = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(read::<_, 1>(&mut stream).await?[0]),
        _ => return Err(Code::HostProxyRefused),
    };
    let mut bound = vec![0u8; skip + 2];
    stream
        .read_exact(&mut bound)
        .await
        .map_err(|_| Code::HostProxyUnreachable)?;
    Ok(stream)
}

/// `05 01 00 <address> <port>`. A name over 255 bytes is [`Code::HostUrlInvalid`].
fn connect_request(target: &BoundUrl) -> Result<Vec<u8>, Code> {
    let mut request = vec![VERSION, 1, 0];
    match target.host() {
        Host::Name(name) => {
            request.push(3);
            request.push(u8::try_from(name.len()).map_err(|_| Code::HostUrlInvalid)?);
            request.extend_from_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    Ok(request)
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), Code> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| Code::HostProxyUnreachable)?;
    stream.flush().await.map_err(|_| Code::HostProxyUnreachable)
}

async fn read<S: AsyncRead + Unpin, const N: usize>(stream: &mut S) -> Result<[u8; N], Code> {
    let mut out = [0u8; N];
    stream
        .read_exact(&mut out)
        .await
        .map_err(|_| Code::HostProxyUnreachable)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::connect_request;
    use crate::url::BoundUrl;

    #[test]
    fn the_target_travels_as_a_name_or_as_its_literal() {
        let name = BoundUrl::parse("https://api.example.com:8443/").unwrap();
        let mut want = vec![5, 1, 0, 3, 15];
        want.extend_from_slice(b"api.example.com");
        want.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(connect_request(&name).unwrap(), want);
        let ip = BoundUrl::parse("https://23.0.0.1/").unwrap();
        assert_eq!(
            connect_request(&ip).unwrap(),
            [5, 1, 0, 1, 23, 0, 0, 1, 1, 187]
        );
    }
}
