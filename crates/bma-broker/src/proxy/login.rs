//! The proxy login on the wire (104/20, steps 2 and 8): the `Proxy-Authorization` line of a
//! `CONNECT` request and the SOCKS5 username/password message. Written only to the proxy, only
//! after the proxy hop is TLS when there is a login, and never into the target's request.

#![allow(clippy::disallowed_methods)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_types::Code;
use zeroize::Zeroizing;

use super::username::MAX_LOGIN_BYTES;
use crate::secret::SecretBytes;

/// A proxy login: the rendered username and the sealed password.
pub(crate) struct Login<'a> {
    pub username: Zeroizing<String>,
    pub secret: &'a SecretBytes,
}

impl Login<'_> {
    /// `Proxy-Authorization: Basic base64(username:password)\r\n`.
    pub fn connect_header(&self) -> Zeroizing<Vec<u8>> {
        let pair = self.pair();
        let encoded = Zeroizing::new(STANDARD.encode(&*pair));
        let mut line = Zeroizing::new(b"Proxy-Authorization: Basic ".to_vec());
        line.extend_from_slice(encoded.as_bytes());
        line.extend_from_slice(b"\r\n");
        line
    }

    /// RFC 1929: `01 ulen username plen password`. A part past 255 bytes is
    /// [`Code::SecretFormatUnsupported`].
    pub fn socks5_message(&self) -> Result<Zeroizing<Vec<u8>>, Code> {
        let (user, pass) = (self.username.as_bytes(), self.secret.expose());
        let too_long = |part: &[u8]| part.is_empty() || part.len() > MAX_LOGIN_BYTES;
        if too_long(user) || too_long(pass) {
            return Err(Code::SecretFormatUnsupported);
        }
        let mut message = Zeroizing::new(Vec::with_capacity(3 + user.len() + pass.len()));
        message.push(1);
        message.push(u8::try_from(user.len()).map_err(|_| Code::SecretFormatUnsupported)?);
        message.extend_from_slice(user);
        message.push(u8::try_from(pass.len()).map_err(|_| Code::SecretFormatUnsupported)?);
        message.extend_from_slice(pass);
        Ok(message)
    }

    /// `username:password`: the redactor scrubs it and its encodings, the `Basic` value among
    /// them, beside the password itself.
    pub fn pair(&self) -> Zeroizing<Vec<u8>> {
        let mut pair = Zeroizing::new(format!("{}:", *self.username).into_bytes());
        pair.extend_from_slice(self.secret.expose());
        pair
    }
}
