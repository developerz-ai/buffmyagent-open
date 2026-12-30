//! Query-string SigV4: a presigned URL for one object of an S3 compatible store (104/28).
//!
//! The executor signs after resolve and binding, with its own clock, and hands the URL to the
//! caller. The URL is a capability: [`Presigned`] has no `Debug` that prints it and no `Display`;
//! [`Presigned::expose`] is the one reader. Every limit in [`limits`] runs before anything is
//! signed, and a refusal is a [`Refusal`] whose cause is a fixed phrase, never an echo of input.
//!
//! The signature covers `host`, and for a `PUT` also `content-length`, `content-type`,
//! `if-none-match: *` unless `overwrite`, and `x-amz-content-sha256` when the caller gave the
//! digest. The payload hash is that digest, else `UNSIGNED-PAYLOAD`. A session token is not
//! supported.

mod disposition;
mod form;
mod limits;

use std::fmt;

use zeroize::Zeroizing;

use crate::sigv4::{ALGORITHM, Keys, UNSIGNED, encode, hmac, timestamp};
pub use disposition::asked_query;
pub use form::{admit_login, presign_login};
pub use limits::{MAX_KEY_BYTES, MAX_PUT_BYTES, MAX_SHARE_SECONDS, MAX_TRANSFER_SECONDS};

use bma_types::Code;
use sha2::{Digest, Sha256};

use crate::inject::{Injection, aws_value};
use crate::{Refusal, SecretBytes};

/// The methods a link may carry. `DELETE`, multipart and bucket calls are not representable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresignMethod {
    /// Read the object.
    Get,
    /// Read the object's metadata.
    Head,
    /// Create the object.
    Put,
}

impl PresignMethod {
    /// Parses a method name; anything but `GET`, `HEAD` and `PUT` is `X_HOST_METHOD_NOT_ALLOWED`.
    pub fn parse(name: &str) -> Result<Self, Refusal> {
        match name {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "PUT" => Ok(Self::Put),
            _ => Err(Code::HostMethodNotAllowed.into()),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
        }
    }
}

/// How the bucket is addressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressStyle {
    /// `https://<endpoint>/<bucket>/<key>`.
    Path,
    /// `https://<bucket>.<endpoint>/<key>`. The bucket name may not contain a dot.
    VirtualHost,
}

/// What a `PUT` must carry. Each field is signed, so the upload has to match.
#[derive(Clone, Copy, Debug)]
pub struct Upload<'a> {
    /// A `type/subtype` media type without parameters.
    pub content_type: &'a str,
    /// Exact body size, at most [`MAX_PUT_BYTES`].
    pub content_length: u64,
    /// Lowercase hex SHA-256 of the body, signed when given.
    pub content_sha256: Option<&'a str>,
    /// `false` signs `if-none-match: *`, so the store refuses to replace an object.
    pub overwrite: bool,
}

/// One link to ask for.
#[derive(Clone, Copy, Debug)]
pub struct PresignSpec<'a> {
    /// The method.
    pub method: PresignMethod,
    /// The bound endpoint, `host` or `host:port`, no scheme and no path.
    pub endpoint: &'a str,
    /// Path or virtual-host addressing.
    pub style: AddressStyle,
    /// The bucket.
    pub bucket: &'a str,
    /// One object key, under `prefix`.
    pub key: &'a str,
    /// The connection's key prefix: empty, or ending in `/`.
    pub prefix: &'a str,
    /// The signing region.
    pub region: &'a str,
    /// Lifetime in seconds: 1 to 3600, or to 7 days with `share`.
    pub seconds: u64,
    /// A share link, turned on by the person for the bucket: lifts the ceiling to 7 days.
    pub share: bool,
    /// Required for `PUT`, refused otherwise.
    pub upload: Option<Upload<'a>>,
    /// For `GET` and `HEAD`: the file name a browser saves the object as.
    pub download_name: Option<&'a str>,
}

/// A signed link. The URL is a capability: keep it out of audit rows, logs and metrics.
pub struct Presigned {
    url: String,
    /// Unix seconds at which the link stops working.
    pub expires_at: u64,
    /// The headers the uploader must send exactly, `host` excluded, lowercase names.
    pub headers_to_send: Vec<(String, String)>,
}

impl Presigned {
    /// The URL with its signature. Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.url
    }
}

impl fmt::Debug for Presigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presigned")
            .field("url", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("headers", &self.headers_to_send.len())
            .finish()
    }
}

/// The object's URL without a signature, `https://<authority><path>`, once every limit that
/// reads only `spec` passed (all but the region; [`presign`] runs them again). The executor
/// admits this URL against the sealed binding before it resolves or signs anything.
///
/// # Errors
///
/// The refusal of the first limit `spec` breaks.
pub fn object_url(spec: &PresignSpec<'_>) -> Result<String, Refusal> {
    let checked = limits::object(spec)?;
    Ok(format!("https://{}{}", checked.authority, checked.path))
}

/// [`presign`] with a sealed credential: `injection` must be `aws_sigv4` with service `s3`, and
/// its value the JCS `{access_key_id, secret_access_key}` that injection holds. The region is the
/// sealed one; `spec.region` is not read. One sealed item thus serves a brokered `exec` to the
/// store and a link to one of its objects.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for another injection, service or value, or [`presign`]'s.
pub fn presign_sealed(
    spec: &PresignSpec<'_>,
    injection: &Injection,
    secret: &SecretBytes,
    now_unix: u64,
) -> Result<Presigned, Refusal> {
    let Injection::AwsSigv4 { region, service } = injection else {
        return Err(Code::SecretFormatUnsupported.into());
    };
    if service != "s3" {
        return Err(Code::SecretFormatUnsupported.into());
    }
    let value = aws_value(secret)?;
    let keys = Keys {
        access_key_id: &value.access_key_id,
        secret_access_key: value.secret_access_key.as_bytes(),
        session_token: value.session_token.as_ref().map(|token| token.as_str()),
    };
    presign(&PresignSpec { region, ..*spec }, &keys, now_unix)
}

/// Signs `spec` at `now_unix`, the executor's clock. `keys.session_token` must be `None`.
///
/// Clock skew (step 8): the date in the URL is the executor clock and the requested lifetime
/// must not exceed the limit, so the 60 seconds of tolerance only ever covers a store whose
/// clock is behind ours; it never lengthens a link.
pub fn presign(
    spec: &PresignSpec<'_>,
    keys: &Keys<'_>,
    now_unix: u64,
) -> Result<Presigned, Refusal> {
    let checked = limits::check(spec, keys)?;
    let (stamp, day) = timestamp(now_unix);
    let scope = format!("{day}/{}/s3/aws4_request", spec.region);
    let credential = format!("{}/{scope}", keys.access_key_id);

    let mut headers: Vec<(&str, String)> = vec![("host", checked.authority.clone())];
    let mut sent = Vec::new();
    let mut payload = UNSIGNED.to_owned();
    if let Some(up) = &spec.upload {
        headers.push(("content-length", up.content_length.to_string()));
        headers.push(("content-type", up.content_type.to_owned()));
        if !up.overwrite {
            headers.push(("if-none-match", "*".to_owned()));
        }
        if let Some(sha) = up.content_sha256 {
            headers.push(("x-amz-content-sha256", sha.to_owned()));
            sha.clone_into(&mut payload);
        }
        headers.sort_by(|a, b| a.0.cmp(b.0));
        sent = headers
            .iter()
            .filter(|(name, _)| *name != "host")
            .map(|(n, v)| ((*n).to_owned(), v.clone()))
            .collect();
    }
    let signed_names = headers
        .iter()
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(";");
    let header_block: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();

    let mut query: Vec<(String, String)> = vec![
        ("X-Amz-Algorithm".into(), ALGORITHM.into()),
        ("X-Amz-Credential".into(), credential),
        ("X-Amz-Date".into(), stamp.clone()),
        ("X-Amz-Expires".into(), spec.seconds.to_string()),
        ("X-Amz-SignedHeaders".into(), signed_names.clone()),
    ];
    if let Some(name) = spec.download_name {
        query.push((disposition::PARAMETER.into(), disposition::value(name)));
    }
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(n, v)| (encode(n.as_bytes()), encode(v.as_bytes())))
        .collect();
    pairs.sort();
    let canonical_query = pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{}\n{}\n{canonical_query}\n{header_block}\n{signed_names}\n{payload}",
        spec.method.as_str(),
        checked.path
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{stamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let mut seed = Zeroizing::new(Vec::with_capacity(keys.secret_access_key.len() + 4));
    seed.extend_from_slice(b"AWS4");
    seed.extend_from_slice(keys.secret_access_key);
    let k_date = hmac(&seed, day.as_bytes())?;
    let k_region = hmac(k_date.as_slice(), spec.region.as_bytes())?;
    let k_service = hmac(k_region.as_slice(), b"s3")?;
    let k_signing = hmac(k_service.as_slice(), b"aws4_request")?;
    let signature = hmac(k_signing.as_slice(), string_to_sign.as_bytes())?;

    Ok(Presigned {
        url: format!(
            "https://{}{}?{canonical_query}&X-Amz-Signature={}",
            checked.authority,
            checked.path,
            hex::encode(signature.as_slice())
        ),
        expires_at: now_unix.saturating_add(spec.seconds),
        headers_to_send: sent,
    })
}
