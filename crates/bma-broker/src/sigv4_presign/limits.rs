//! The limits of 104/28 step 2, all checked before anything is signed.

use bma_types::Code;

use super::{AddressStyle, PresignMethod, PresignSpec};
use crate::Refusal;
use crate::sigv4::{Keys, encode};

/// The longest object key S3 accepts, in UTF-8 bytes.
pub const MAX_KEY_BYTES: usize = 1024;
/// The largest single-request `PUT` of S3: 5 GiB.
pub const MAX_PUT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// The longest transfer link: 60 minutes.
pub const MAX_TRANSFER_SECONDS: u64 = 60 * 60;
/// The longest share link, which is also the SigV4 ceiling: 7 days.
pub const MAX_SHARE_SECONDS: u64 = 7 * 24 * 60 * 60;
const MAX_TYPE_BYTES: usize = 255;

/// What a passed check yields: the host and path exactly as they go on the wire.
pub(super) struct Checked {
    pub authority: String,
    pub path: String,
}

/// `X_BROKER_REQUEST_INVALID` with a fixed phrase.
pub(super) fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

fn outside(cause: &'static str) -> Refusal {
    Refusal::from(Code::HostPathNotAllowed).with_cause(cause)
}

/// Runs every limit. Nothing here reads the secret.
pub(super) fn check(spec: &PresignSpec<'_>, with: &Keys<'_>) -> Result<Checked, Refusal> {
    keys(spec.region, with)?;
    object(spec)
}

/// What the keys and the region must be for a link to name them.
pub(super) fn keys(region: &str, keys: &Keys<'_>) -> Result<(), Refusal> {
    let printable = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic());
    if keys.session_token.is_some() {
        return Err(invalid("session tokens are not signed"));
    }
    if !printable(keys.access_key_id)
        || keys.access_key_id.contains('/')
        || keys.secret_access_key.is_empty()
        || !printable(region)
        || region.contains('/')
    {
        return Err(Code::SecretFormatUnsupported.into());
    }
    Ok(())
}

/// Every limit that reads only the spec (its region aside): the object's host and path.
pub(super) fn object(spec: &PresignSpec<'_>) -> Result<Checked, Refusal> {
    seconds(spec)?;
    upload(spec)?;
    if let Some(name) = spec.download_name {
        if spec.method == PresignMethod::Put {
            return Err(invalid("download name on a PUT"));
        }
        super::disposition::check(name)?;
    }
    prefix(spec.prefix)?;
    key(spec.key, spec.prefix)?;
    let endpoint = endpoint(spec.endpoint)?;
    bucket(spec.bucket, spec.style)?;
    let (authority, path) = match spec.style {
        AddressStyle::Path => (
            endpoint.to_owned(),
            format!("/{}/{}", spec.bucket, encode_key(spec.key)),
        ),
        AddressStyle::VirtualHost => (
            format!("{}.{endpoint}", spec.bucket),
            format!("/{}", encode_key(spec.key)),
        ),
    };
    Ok(Checked { authority, path })
}

fn encode_key(key: &str) -> String {
    key.split('/')
        .map(|segment| encode(segment.as_bytes()))
        .collect::<Vec<_>>()
        .join("/")
}

/// Lifetime. The URL's date is the executor clock, so the 60 s tolerance of step 8 is not added
/// to the request: the requested seconds must be at or under the limit.
fn seconds(spec: &PresignSpec<'_>) -> Result<(), Refusal> {
    let limit = if spec.share {
        MAX_SHARE_SECONDS
    } else {
        MAX_TRANSFER_SECONDS
    };
    if spec.seconds == 0 || spec.seconds > limit {
        return Err(invalid("lifetime out of range"));
    }
    Ok(())
}

fn upload(spec: &PresignSpec<'_>) -> Result<(), Refusal> {
    match (spec.method, &spec.upload) {
        (PresignMethod::Put, Some(up)) => {
            if up.content_length > MAX_PUT_BYTES {
                return Err(invalid("body too large"));
            }
            media_type(up.content_type)?;
            if let Some(sha) = up.content_sha256
                && !(sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            {
                return Err(invalid("content_sha256 is not lowercase hex"));
            }
            Ok(())
        }
        (PresignMethod::Put, None) => Err(invalid("a PUT needs its content type and length")),
        (_, Some(_)) => Err(invalid("an upload on a read")),
        (_, None) => Ok(()),
    }
}

/// `token/token`, ASCII, no parameters.
fn media_type(text: &str) -> Result<(), Refusal> {
    let token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    };
    match text.split_once('/') {
        Some((a, b)) if text.len() <= MAX_TYPE_BYTES && token(a) && token(b) => Ok(()),
        _ => Err(invalid("content type is not type/subtype")),
    }
}

/// A prefix is empty or ends in `/`, with no empty or dot segment.
fn prefix(prefix: &str) -> Result<(), Refusal> {
    if prefix.is_empty() {
        return Ok(());
    }
    let Some(body) = prefix.strip_suffix('/') else {
        return Err(invalid("prefix must end in a slash"));
    };
    segments(body, "prefix is not a plain path")
}

fn segments(path: &str, cause: &'static str) -> Result<(), Refusal> {
    if path
        .split('/')
        .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(outside(cause));
    }
    Ok(())
}

/// One object under `prefix`: no wildcard, no control character, no empty or dot segment.
fn key(key: &str, prefix: &str) -> Result<(), Refusal> {
    if key.is_empty() {
        return Err(outside("the path must name one object"));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(outside("key too long"));
    }
    if key.contains('*') {
        return Err(outside("no wildcard"));
    }
    if key.chars().any(char::is_control) {
        return Err(outside("control character in key"));
    }
    segments(key, "key is not one object path")?;
    if !key.starts_with(prefix) {
        return Err(outside("key outside the connection prefix"));
    }
    Ok(())
}

/// The endpoint as `host` or `host:port`: no scheme, path, userinfo or space.
fn endpoint(endpoint: &str) -> Result<&str, Refusal> {
    let (host, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (endpoint, None),
    };
    let host_ok = !host.is_empty()
        && !host.starts_with(['.', '-'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.bytes().any(|b| b.is_ascii_uppercase());
    let port_ok =
        port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    if host_ok && port_ok {
        Ok(endpoint)
    } else {
        Err(invalid("endpoint is not a bare host"))
    }
}

/// S3 bucket naming: 3 to 63 of lowercase letters, digits, hyphen and dot, edges alphanumeric,
/// no `..`, not an IPv4 address. Virtual-host addressing also refuses a dot: the name would add
/// a label and break the wildcard certificate.
fn bucket(name: &str, style: AddressStyle) -> Result<(), Refusal> {
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let ok = (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && edge(name.bytes().next())
        && edge(name.bytes().last())
        && !name.contains("..")
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !(style == AddressStyle::VirtualHost && name.contains('.'));
    if ok {
        Ok(())
    } else {
        Err(invalid("bucket name"))
    }
}
