//! One `ExecRequest` v1 in, one `ExecResult` v1 out, in the browser: the native executor's steps
//! in the same order, each from the same shared code, with the extension's capability set.
//!
//! | Step | Shared code |
//! |---|---|
//! | strict parse, shapes, expiry | `bma_exec::check::{parse, validate_shape}` |
//! | capability set (kinds, proxy, vendors, headers, IP literals, internal names) | `bma_exec::capability::admit` over `bma_broker::capability::EXTENSION` |
//! | replay record | the host's consumed-nonce store, key `exec:<id>` |
//! | URL, method, scope | `bma_broker::{BoundUrl, method, Scope}` |
//! | secret, sealed binding | `bma_resolve::Resolver` with the device key ([`crate::keys`]), no vendor source |
//! | injection kind | `bma_exec::capability::admit_injection` |
//! | canonical request and hash | `bma_exec::wire::canonical_http` |
//! | gate and proof | `bma_approval::Gate::check` ([`crate::gate`]) |
//! | hops: binding, scope, header rules, injection, redirects | `bma_broker::transport::drive` over [`FetchTransport`] |
//! | caps and redaction of the body | `bma_broker::Pipe` |

use std::time::{Duration, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::capability::EXTENSION;
use bma_broker::transport::{Head, drive, scrub_refusal};
use bma_broker::{
    BoundUrl, Call, Credential, Decoder, InjectPlan, Limits, Pipe, Redactor, Refusal, TaintFacts,
    flags, needles_for,
};
use bma_exec::message::{ExecRequest, Kind};
use bma_exec::result::{BodyResult, ExecResult, HttpResult};
use bma_exec::{capability, check, wire};
use bma_resolve::{
    Clock, HelperKeyring, ResolveInput, Resolved, Resolver, SecretControl, VaultKind,
};
use bma_types::Code;

use crate::Inner;
use crate::fetch_transport::{FetchTransport, read_body};
use crate::gate::{Gated, check as gate_check};
use crate::keys::{DeviceKey, wrap_enc};

/// The host's clock, read once per call.
struct At(u64);

impl Clock for At {
    fn now(&self) -> u64 {
        self.0
    }
}

/// Runs one message. Never fails: a refusal is a result.
pub(crate) async fn run(core: &Inner, bytes: &[u8]) -> ExecResult {
    let request = match check::parse(bytes) {
        Ok(request) => request,
        Err((id, refusal)) => return ExecResult::refusal(&id, &refusal),
    };
    let id = request.id.clone();
    match admitted(core, request).await {
        Ok(result) => result,
        Err((refusal, hash)) => {
            let mut result = ExecResult::refusal(&id, &refusal);
            result.request_hash = hash;
            result
        }
    }
}

type Refused = (Refusal, Option<String>);

fn bare(refusal: impl Into<Refusal>) -> Refused {
    (refusal.into(), None)
}

async fn admitted(core: &Inner, mut request: ExecRequest) -> Result<ExecResult, Refused> {
    let now_ms = core.host.unix_millis();
    let now = now_ms / 1000;
    check::validate_shape(&request, now).map_err(bare)?;
    capability::admit(&EXTENSION, &request).map_err(bare)?;
    let keys = [format!("exec:{}", request.id)];
    if !core.claim(&keys, request.exp, now) || core.host.consumed(&keys).await {
        return Err(bare(Code::BrokerRequestReplayed));
    }
    core.host.consume(&keys, request.exp).await.map_err(bare)?;
    match request.connection.kind {
        Kind::Http => http(core, &mut request, now_ms).await,
        // `mcp_http` is in the extension's set; its session and token custody run on the
        // native executor only so far (open point, 105/21).
        _ => Err(bare(
            Refusal::from(Code::HelperUnsupported).with_cause("kind"),
        )),
    }
}

async fn http(core: &Inner, request: &mut ExecRequest, now_ms: u64) -> Result<ExecResult, Refused> {
    let now = now_ms / 1000;
    let mut parsed = wire::parse_owned(std::mem::take(&mut request.request)).map_err(bare)?;
    let url = BoundUrl::parse(&parsed.url).map_err(bare)?;
    let method = bma_broker::method::parse(&parsed.method).map_err(bare)?;
    request
        .connection
        .scope
        .check(&method, &url)
        .map_err(bare)?;
    let body = wire::take_body(&mut parsed).map_err(bare)?;
    wire::no_body_on_safe(&method, &body).map_err(bare)?;
    let mut resolved = resolve(core, request, now).await.map_err(bare)?;
    if let Some(resolved) = &mut resolved {
        capability::admit_resolved(&EXTENSION, resolved).map_err(bare)?;
        // A sealed form (104/27): the row's plain values, each under a listed plain field only.
        if let Some(form) = &mut resolved.form {
            bma_exec::form::admit_plain(form, &request.connection.fields).map_err(bare)?;
        }
    }
    let binding = match &resolved {
        Some(resolved) => resolved.binding.clone(),
        None => wire::row_binding(request).map_err(bare)?,
    };
    binding.check(&url).map_err(bare)?;
    let headers = std::mem::take(&mut parsed.headers);
    let (url, headers, body) = match resolved.as_ref().and_then(|r| r.form.as_ref()) {
        Some(form) => {
            let filled = bma_exec::form::fill(form, &method, url, headers, body).map_err(bare)?;
            let scope = &request.connection.scope;
            scope.check(&method, &filled.url).map_err(bare)?;
            binding.check(&filled.url).map_err(bare)?;
            wire::no_body_on_safe(&method, &filled.body).map_err(bare)?;
            (filled.url, filled.headers, filled.body)
        }
        None => (url, headers, body),
    };
    let reserved = wire::reserved_headers(resolved.as_ref());
    let (canonical, hash) =
        wire::canonical_http(request, &method, &url, &headers, &reserved, &body).map_err(bare)?;
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    let tags = resolved.as_ref().map_or(&[][..], |r| r.tags.as_slice());
    let gated = Gated {
        request,
        canonical: &canonical,
        url: &url,
        method: method.as_str(),
        body: &body,
        headers: &headers,
        reserved: &reserved,
        tags,
    };
    let matched = gate_check(core, &gated, now).await.map_err(with_hash)?;
    let limits = EXTENSION.clamp(Limits::from(request.limits));
    let form = resolved.as_ref().and_then(|r| r.form.as_ref());
    let plan = form
        .map(|form| InjectPlan::build(&form.rules, &form.fields, now))
        .transpose()
        .map_err(with_hash)?;
    let credential = resolved
        .as_ref()
        .filter(|r| r.form.is_none())
        .map(|r| Credential {
            injection: &r.inject,
            secret: &r.secret,
        });
    let call = Call {
        method,
        url,
        headers,
        body,
        binding: &binding,
        scope: &request.connection.scope,
        credential,
        plan: plan.as_ref(),
        approval: request.approval.is_some(),
        gate_matched: matched,
        limits,
        session_tainted: request.session_tainted || request.tainted_input,
        time: UNIX_EPOCH + Duration::from_millis(now_ms),
    };
    let (needles, mut warnings) =
        needles_for(credential, plan.as_ref(), None).map_err(with_hash)?;
    let deadline = u64::try_from(limits.deadline.as_millis()).unwrap_or(u64::MAX);
    let mut transport = FetchTransport::new(deadline);
    let landed = drive(&mut transport, &EXTENSION, &call, &mut warnings)
        .await
        .map_err(|refusal| with_hash(scrub_refusal(refusal, &needles)))?;
    let head = Head::of(&landed.answer.headers, &landed.url, &needles);
    // The browser decodes the body itself: the pipe's decoder is the identity.
    let decoder = Decoder::for_encoding(None).map_err(|code| with_hash(code.into()))?;
    let mut pipe = Pipe::new(decoder, Redactor::new(needles), limits.max_response_bytes);
    let bytes = read_body(landed.answer.body, &mut pipe)
        .await
        .map_err(|code| with_hash(code.into()))?;
    let redactions = head.redactions + pipe.redactions();
    let facts = TaintFacts {
        session_tainted: call.session_tainted,
        credential: call.credential.is_some(),
        bound: true,
        redactions,
        dialed_private: false,
        via_proxy: false,
        proxy_fallback: false,
    };
    let mut result = ExecResult::ok(&request.id);
    result.flags = flags(facts).into_iter().map(Into::into).collect();
    result.redactions = redactions;
    result.warnings = warnings.into_iter().map(Into::into).collect();
    result.http = Some(HttpResult {
        status: landed.answer.status,
        headers: head.headers,
        final_url: head.final_url,
    });
    // No handle store in the browser: the body (at most the 8 MiB cap) is answered inline.
    result.body = Some(BodyResult::Inline {
        inline_b64: URL_SAFE_NO_PAD.encode(&bytes),
    });
    result.request_hash = Some(hash);
    Ok(result)
}

/// The connection's secret, opened in wasm memory with the device key, or `None`.
async fn resolve(
    core: &Inner,
    request: &ExecRequest,
    now: u64,
) -> Result<Option<Resolved>, Refusal> {
    let Some(spec) = &request.connection.secret else {
        return Ok(None);
    };
    let reference = wire::secret_ref(&spec.reference, spec.item)?;
    let fallback = spec
        .fallback
        .iter()
        .map(|f| wire::secret_ref(&f.reference, f.item))
        .collect::<Result<Vec<_>, _>>()?;
    let items = wire::sealed_items(request.org, &request.items)?;
    let current = wire::current_of(&request.items);
    let peers = items
        .iter()
        .filter(|item| item.vault == VaultKind::Private)
        .filter_map(|item| wrap_enc(&item.wrap))
        .collect();
    let device = DeviceKey::for_peers(&core.host, core.device_public, peers).await?;
    let keyring = HelperKeyring::new(&device, &core.writers);
    let resolver = Resolver {
        keyring: &keyring,
        op: None,
        bw: None,
        clock: &At(now),
    };
    let input = ResolveInput {
        org: request.org,
        connection_id: request.connection.id,
        reference: &reference,
        fallback: &fallback,
        control: SecretControl {
            revoked: spec.revoked,
            expires_at: spec.expires_at,
        },
        row_hosts: &request.connection.hosts,
        items: &items,
        current: &current,
    };
    Ok(Some(resolver.resolve(&input, &core.cache)?))
}
