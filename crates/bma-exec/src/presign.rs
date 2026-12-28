//! The `s3_presign` kind (104/28): a query-string SigV4 link to one object of an S3 compatible
//! store, signed with the connection's sealed `aws_sigv4` credential (service `s3`). Nothing is
//! dialled: whoever holds the link moves the bytes.
//!
//! After the executor's step 1 (admission, the capability check), in this fixed order, a later
//! step never running once an earlier one refused:
//!
//! | Step | What |
//! |---|---|
//! | 2 | The kind request, strictly. The bucket is the connection's; a share link needs `share_links`; a `PUT` needs `create_only_enforced` (else it is a brokered `exec` upload) |
//! | 3 | Every limit that reads only the request (`object_url`), the object URL parsed once and equal to the text that is signed, the connection's scope |
//! | 4 | The sealed secret, refused unless it is `aws_sigv4` with service `s3`; its region is the one signed |
//! | 5 | The sealed binding names the object's host exactly: the endpoint (path style) or `<bucket>.<endpoint>` |
//! | 6 | The canonical request: the method, the object URL with the link's `X-Amz-Expires`, an upload's `content-length` and a download's `response-content-disposition`, the other headers the link signs, the S3 key by item and version, no body. So an approval holds for one lifetime, one size, one name and one key |
//! | 7 | The gate: a `PUT` with `overwrite` reads as `delete` ([`gate_effect`]), so the destroying-data gate matches it. 7b: an approval is spent |
//! | 8 | Signing, with the executor's clock. An overwrite is signed without `if-none-match: *` only here, after the gate |
//!
//! The link is answered once, in [`PresignResult`]; this module logs nothing about it.
//!
//! [`gate_effect`]: crate::presign_message::gate_effect

use std::time::Instant;

use bma_broker::sigv4_presign::{
    AddressStyle, PresignMethod, PresignSpec, Upload, asked_query, object_url, presign_sealed,
};
use bma_broker::{BoundUrl, Injection, Refusal};
use bma_canon::SecretRole;
use bma_types::Code;
use sha2::{Digest, Sha256};

use crate::body_encoding::BodyEncoding;
use crate::executor::{Executor, elapsed_ms};
use crate::hooks::GateInput;
use crate::message::ExecRequest;
use crate::presign_message::{PresignAudit, PresignRequest, PresignResult, S3Connection};
use crate::result::ExecResult;
use crate::{check, output, secret, secret_use};

type Refused = (Refusal, Option<String>);

fn invalid(cause: &'static str) -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause(cause)
}

fn bare(refusal: impl Into<Refusal>) -> Refused {
    (refusal.into(), None)
}

/// Runs one `s3_presign` call, steps 2 to 8.
pub async fn run(exec: &Executor, request: &ExecRequest) -> ExecResult {
    let result = match sign(exec, request).await {
        Ok(result) => result,
        Err((refusal, hash)) => output::refused(request, &refusal, hash),
    };
    crate::hooks::after_spend(request, result)
}

/// Step 2: what the connection allows, before any limit or secret is read.
fn admit<'a>(
    request: &'a ExecRequest,
    asked: &PresignRequest,
) -> Result<(&'a S3Connection, PresignMethod), Refusal> {
    let store = request
        .connection
        .s3
        .as_ref()
        .ok_or_else(|| invalid("connection.s3"))?;
    let method = PresignMethod::parse(&asked.method)?;
    if asked.bucket != store.bucket {
        return Err(
            Refusal::from(Code::HostPathNotAllowed).with_cause("not the connection's bucket")
        );
    }
    if asked.share && !store.share_links {
        return Err(invalid("share links are off for this bucket"));
    }
    if method == PresignMethod::Put && !store.create_only_enforced {
        // `109/14`: such a link could replace the object it just created.
        return Err(Refusal::from(Code::HostMethodNotAllowed)
            .with_cause("this store does not enforce create-only: upload through exec"));
    }
    let upload_fields = asked.content_type.is_some()
        || asked.content_length.is_some()
        || asked.content_sha256.is_some()
        || asked.overwrite;
    if method != PresignMethod::Put && upload_fields {
        return Err(invalid("upload fields on a read"));
    }
    Ok((store, method))
}

/// The upload a `PUT` signs, from the request.
fn upload(asked: &PresignRequest) -> Result<Upload<'_>, Refusal> {
    Ok(Upload {
        content_type: asked
            .content_type
            .as_deref()
            .ok_or_else(|| invalid("a PUT needs its content type and length"))?,
        content_length: asked
            .content_length
            .ok_or_else(|| invalid("a PUT needs its content type and length"))?,
        content_sha256: asked.content_sha256.as_deref(),
        overwrite: asked.overwrite,
    })
}

/// The headers a link signs besides `host`, lowercase and sorted: what the uploader must send.
/// The canonical request's header digest covers each but `content-length`, which
/// [`asked_query`] names in the URL.
#[must_use]
pub fn signed_headers(upload: Option<&Upload<'_>>) -> Vec<(String, String)> {
    let Some(up) = upload else {
        return Vec::new();
    };
    let mut headers = vec![
        ("content-length".to_owned(), up.content_length.to_string()),
        ("content-type".to_owned(), up.content_type.to_owned()),
    ];
    if !up.overwrite {
        headers.push(("if-none-match".to_owned(), "*".to_owned()));
    }
    if let Some(sha) = up.content_sha256 {
        headers.push(("x-amz-content-sha256".to_owned(), sha.to_owned()));
    }
    headers
}

async fn sign(exec: &Executor, request: &ExecRequest) -> Result<ExecResult, Refused> {
    // 2. The kind request and what the connection allows.
    let asked: PresignRequest =
        serde_json::from_value(request.request.clone()).map_err(|_| bare(invalid("request")))?;
    let (store, method) = admit(request, &asked).map_err(bare)?;
    let upload = match method {
        PresignMethod::Put => Some(upload(&asked).map_err(bare)?),
        _ => None,
    };
    // 3. The limits, the object URL (parsed once), the scope.
    let seconds = asked
        .minutes
        .checked_mul(60)
        .ok_or_else(|| bare(invalid("lifetime out of range")))?;
    let spec = PresignSpec {
        method,
        endpoint: &store.endpoint,
        style: if store.path_style {
            AddressStyle::Path
        } else {
            AddressStyle::VirtualHost
        },
        bucket: &asked.bucket,
        key: &asked.key,
        prefix: &store.prefix,
        // The sealed region is signed (`presign_sealed`): this is never read.
        region: "",
        seconds,
        share: asked.share,
        upload,
        download_name: asked.download_name.as_deref(),
    };
    let object = object_url(&spec).map_err(bare)?;
    let url = BoundUrl::parse(&object).map_err(bare)?;
    // The host is checked on the parsed URL and signed from the text: they must be one. An
    // endpoint that parses to another spelling (`:443`, a trailing dot, `0x7f.1`) is refused.
    if url.as_str() != object {
        return Err(bare(invalid("connection.s3")));
    }
    let http_method = bma_broker::method::parse(&asked.method).map_err(bare)?;
    let scope = &request.connection.scope;
    scope.check(&http_method, &url).map_err(bare)?;
    // 4. The sealed secret.
    let started = Instant::now();
    let resolved = secret::resolve(exec, request)
        .await
        .map_err(bare)?
        .ok_or_else(|| {
            bare(Refusal::from(Code::SecretFormatUnsupported).with_cause("no secret"))
        })?;
    let resolve_ms = elapsed_ms(started);
    let s3_key = matches!(&resolved.inject, Injection::AwsSigv4 { service, .. } if service == "s3");
    if !s3_key {
        return Err(bare(Code::SecretFormatUnsupported));
    }
    // 5. The sealed binding names this host, exactly.
    if !resolved.binding.names_exactly(&url) {
        return Err(bare(Code::HostNotBound));
    }
    // 6. The canonical request of what the link allows: the object, the lifetime, an upload's size
    // and a download's name in the URL, every other signed header in the digest.
    let headers = signed_headers(spec.upload.as_ref());
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    // Keys from a sealed form are refused above. The connection's proxy is not used, so its login
    // is not named.
    let key = secret_use::named(SecretRole::Connection, &resolved);
    let context = check::context(request, vec![key]).map_err(bare)?;
    let canon = |fault: bma_canon::Fault| {
        bare(Refusal::from(Code::CanonicalInvalid).with_cause(fault.field()))
    };
    let asked_url = format!("{object}?{}", asked_query(&spec));
    let canonical =
        bma_canon::http_request(&context, &asked.method, &asked_url, &pairs, b"").map_err(canon)?;
    let hash = canonical.hash().map_err(canon)?.to_hex();
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    let list_hash = crate::bulk::bind(request, &hash).map_err(with_hash)?;
    // 7. The gate, then the approval spent. The link's holder sends the signed headers.
    let header_names: Vec<String> = headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    exec.parts
        .gate
        .check(&GateInput {
            request,
            canonical: &canonical,
            tags: &resolved.tags,
            consent: &request.consent,
            approval: request.approval.as_ref(),
            sql_class: None,
            list_hash: list_hash.as_deref(),
            body: Some(&[]),
            signed_gates: resolved.signed_gates.as_ref(),
            header_names: &header_names,
            encoding: BodyEncoding::Plain,
        })
        .map_err(with_hash)?;
    crate::hooks::spend_approval(exec, request, Code::HostTimeout)
        .await
        .map_err(with_hash)?;
    // 8. Signed with the executor's clock.
    let presigned =
        presign_sealed(&spec, &resolved.inject, &resolved.secret, exec.now()).map_err(with_hash)?;
    let mut result = ExecResult::ok(&request.id);
    result.request_hash = Some(hash);
    result.timing_ms.resolve = resolve_ms;
    result.presign = Some(PresignResult {
        url: presigned.expose().to_owned(),
        sensitive_url: true,
        expires_at: presigned.expires_at,
        headers_to_send: presigned.headers_to_send,
        audit: PresignAudit {
            bucket: asked.bucket,
            key_sha256: hex::encode(Sha256::digest(asked.key.as_bytes())),
            method: asked.method,
            minutes: asked.minutes,
            overwrite: asked.overwrite,
        },
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bma_broker::sigv4::Keys;
    use bma_broker::sigv4_presign::presign;

    #[test]
    fn the_canonical_headers_are_the_headers_the_link_signs() {
        let keys = Keys {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: b"not-a-real-secret",
            session_token: None,
        };
        for (overwrite, sha) in [(false, None), (true, None), (false, Some(&"ab".repeat(32)))] {
            let up = Upload {
                content_type: "text/plain",
                content_length: 5,
                content_sha256: sha.map(String::as_str),
                overwrite,
            };
            let spec = PresignSpec {
                method: PresignMethod::Put,
                endpoint: "s3.example.com",
                style: AddressStyle::Path,
                bucket: "files",
                key: "a.txt",
                prefix: "",
                region: "us-east-1",
                seconds: 60,
                share: false,
                upload: Some(up),
                download_name: None,
            };
            let signed = presign(&spec, &keys, 1_900_000_000).unwrap();
            assert_eq!(signed.headers_to_send, signed_headers(Some(&up)));
        }
        assert!(signed_headers(None).is_empty());
    }
}
