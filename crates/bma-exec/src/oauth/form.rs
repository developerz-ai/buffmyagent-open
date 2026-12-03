//! `application/x-www-form-urlencoded` bodies for the token and revocation endpoints, built in
//! one reserved buffer that is zeroed when dropped.

use bma_broker::BoundUrl;
use zeroize::Zeroizing;

use crate::oauth::client::{ClientCredential, post_client};
use crate::oauth::token::MAX_TOKEN;

/// `application/x-www-form-urlencoded`, every byte but the unreserved ones percent-encoded.
pub(crate) struct Form(pub(crate) Zeroizing<Vec<u8>>);

impl Default for Form {
    // Reserved up front, as for the sealed value: two tokens or a code and a verifier, and a
    // client secret, of at most 4 KiB each, a URL, the bounded message fields, each byte at most
    // three when encoded.
    fn default() -> Self {
        let most = 3 * MAX_TOKEN + bma_broker::MAX_URL_BYTES + 4096;
        Self(Zeroizing::new(Vec::with_capacity(3 * most + 1024)))
    }
}

impl Form {
    pub(crate) fn pair(&mut self, name: &str, value: &[u8]) {
        if !self.0.is_empty() {
            self.0.push(b'&');
        }
        push_encoded(&mut self.0, name.as_bytes());
        self.0.push(b'=');
        push_encoded(&mut self.0, value);
    }
}

fn push_encoded(out: &mut Vec<u8>, part: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in part {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte);
        } else {
            out.extend_from_slice(&[
                b'%',
                HEX[usize::from(byte >> 4)],
                HEX[usize::from(byte & 15)],
            ]);
        }
    }
}

/// `text` form-encoded on its own, for HTTP Basic client authentication (RFC 6749 2.3.1: the
/// client id and secret are form-encoded before they are joined). Reserved up front, so the
/// buffer never moves and leaves a copy behind.
pub(crate) fn encoded(text: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(3 * text.len()));
    push_encoded(&mut out, text);
    out
}

/// What 103 hands `exchange`: the code and the PKCE verifier, for the token endpoint only.
pub(crate) struct CodeGrant<'a> {
    pub code: &'a str,
    pub verifier: &'a str,
    pub redirect_uri: &'a str,
    pub client_id: &'a str,
    pub resource: &'a BoundUrl,
}

/// `grant_type=authorization_code` with PKCE and the RFC 8707 `resource`.
pub(crate) fn exchange_form(
    grant: &CodeGrant<'_>,
    client: Option<&ClientCredential>,
) -> Zeroizing<Vec<u8>> {
    let mut form = Form::default();
    form.pair("grant_type", b"authorization_code");
    form.pair("code", grant.code.as_bytes());
    form.pair("redirect_uri", grant.redirect_uri.as_bytes());
    form.pair("client_id", grant.client_id.as_bytes());
    form.pair("code_verifier", grant.verifier.as_bytes());
    form.pair("resource", grant.resource.as_str().as_bytes());
    post_client(&mut form, client);
    form.0
}
