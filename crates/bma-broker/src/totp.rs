//! TOTP codes (RFC 6238 over RFC 4226) for the `totp` inject rule.
//!
//! The executor computes the code for the call it is about to send: the seed never leaves the
//! sealed item and the code never reaches the agent. [`decode_seed`] reads a seed as authenticator
//! apps accept it (RFC 4648 base32, any case, spaces and dashes ignored, padding optional);
//! anything else is refused. An `otpauth://` URI is not a seed: the form component parses it.
//! Every buffer that holds the key or a code is zeroized on drop.

use bma_types::Code;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// The shortest decoded seed accepted, in bytes (80 bits, what most services issue).
pub const MIN_SEED: usize = 10;
/// The longest decoded seed accepted, in bytes.
pub const MAX_SEED: usize = 128;
/// The longest period accepted, in seconds.
pub const MAX_PERIOD: u32 = 300;

/// The HMAC hash of a TOTP rule. Spelled as `otpauth://` URIs spell it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default of RFC 6238 and of most services.
    #[default]
    #[serde(rename = "SHA1")]
    Sha1,
    /// HMAC-SHA-256.
    #[serde(rename = "SHA256")]
    Sha256,
    /// HMAC-SHA-512.
    #[serde(rename = "SHA512")]
    Sha512,
}

/// The code's parameters. `digits` is 6, 7 or 8; `period` is 1 to [`MAX_PERIOD`] seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Digits of the code.
    pub digits: u8,
    /// Seconds per step.
    pub period: u32,
    /// The HMAC hash.
    pub algorithm: Algorithm,
}

impl Params {
    /// Refuses digits outside 6 to 8 and a period outside 1 to [`MAX_PERIOD`]
    /// ([`Code::SecretFormatUnsupported`]).
    pub fn check(&self) -> Result<(), Code> {
        if !(6..=8).contains(&self.digits) || !(1..=MAX_PERIOD).contains(&self.period) {
            return Err(Code::SecretFormatUnsupported);
        }
        Ok(())
    }
}

/// Decodes a base32 seed. Spaces and dashes are dropped, letters may be any case, trailing `=`
/// padding is optional. Any other byte, padding inside the text, a length no base32 text can
/// have, or a key outside [`MIN_SEED`]..=[`MAX_SEED`] bytes is [`Code::SecretValueInvalid`].
pub fn decode_seed(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Code> {
    let mut symbols: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut padding = false;
    for &byte in text {
        match byte {
            b' ' | b'-' => {}
            b'=' => padding = true,
            _ if padding => return Err(Code::SecretValueInvalid),
            b'A'..=b'Z' => symbols.push(byte - b'A'),
            b'a'..=b'z' => symbols.push(byte - b'a'),
            b'2'..=b'7' => symbols.push(byte - b'2' + 26),
            _ => return Err(Code::SecretValueInvalid),
        }
    }
    // 1, 3 and 6 symbols past a full group of 8 leave bits no byte string encodes to.
    if matches!(symbols.len() % 8, 1 | 3 | 6) {
        return Err(Code::SecretValueInvalid);
    }
    let mut key = Zeroizing::new(Vec::with_capacity(symbols.len() * 5 / 8));
    let mut buffer: u64 = 0;
    let mut bits = 0u32;
    for &symbol in symbols.iter() {
        buffer = (buffer << 5) | u64::from(symbol);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    buffer.zeroize();
    if !(MIN_SEED..=MAX_SEED).contains(&key.len()) {
        return Err(Code::SecretValueInvalid);
    }
    Ok(key)
}

/// The code for `key` at Unix time `t` (seconds), zero-padded to `params.digits`.
pub fn code(key: &[u8], t: u64, params: Params) -> Result<Zeroizing<String>, Code> {
    params.check()?;
    hotp(key, t / u64::from(params.period), params)
}

/// The codes of the previous, current and next period, in that order. A response that echoes
/// any of them is scrubbed: a server's clock and ours may disagree by one step.
pub fn codes_around(key: &[u8], t: u64, params: Params) -> Result<[Zeroizing<String>; 3], Code> {
    let period = u64::from(params.period);
    Ok([
        code(key, t.saturating_sub(period), params)?,
        code(key, t, params)?,
        code(key, t.saturating_add(period), params)?,
    ])
}

/// RFC 4226 HOTP with the rule's hash and digits.
fn hotp(key: &[u8], counter: u64, params: Params) -> Result<Zeroizing<String>, Code> {
    let message = counter.to_be_bytes();
    let digest = match params.algorithm {
        Algorithm::Sha1 => mac::<Hmac<Sha1>>(key, &message)?,
        Algorithm::Sha256 => mac::<Hmac<Sha256>>(key, &message)?,
        Algorithm::Sha512 => mac::<Hmac<Sha512>>(key, &message)?,
    };
    let last = digest
        .last()
        .copied()
        .ok_or(Code::SecretFormatUnsupported)?;
    let offset = usize::from(last & 0x0f);
    let window = digest
        .get(offset..offset + 4)
        .ok_or(Code::SecretFormatUnsupported)?;
    let binary = u32::from_be_bytes([window[0] & 0x7f, window[1], window[2], window[3]]);
    let modulus = 10u32.pow(u32::from(params.digits));
    let width = usize::from(params.digits);
    Ok(Zeroizing::new(format!(
        "{:0width$}",
        binary % modulus,
        width = width
    )))
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, Code> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| Code::SecretFormatUnsupported)?;
    mac.update(message);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}
