//! One `ExecRequest` v1 in, one `ExecResult` v1 out, in the browser: the native executor's steps
//! in the same order, each from the same shared code, with the extension's capability set.
//!
//! | Step | Shared code |
//! |---|---|
//! | strict parse, the org, shapes, expiry, the ceiling on `exp` | `bma_exec::check` |
//! | capability set (kinds, way out, proxy, vendors, headers, IP literals, internal names) | `bma_exec::capability::admit` over `bma_broker::capability::EXTENSION` |
//! | replay record | the host's consumed-nonce store, key `exec:<id>` |
//! | URL, method, scope, body cap | `bma_exec::call_build::Draft` |
//! | secret, sealed binding | `bma_resolve::Resolver` with the device key ([`crate::keys`]), no vendor source |
//! | injection kind, no whole token set | `bma_exec::capability::admit_resolved`, `call_build::refuse_token_set` |
//! | placeholders, rules that fit, canonical request and hash | `bma_exec::call_build::assemble` |
//! | a bulk item's place in its list | `bma_exec::bulk::bind` |
//! | gate and proof | `bma_approval::Gate::check` on `bma_exec::gate_facts` ([`crate::gate`]) |
//! | hops: binding, scope, header rules, injection, redirects | `bma_broker::transport::drive` over [`FetchTransport`] |
//! | the body: an encoding the browser reads, caps, redaction | [`Encoding`], `bma_broker::Pipe` |

use std::time::{Duration, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::capability::EXTENSION;
use bma_broker::transport::{Head, drive, scrub_refusal};
use bma_broker::{
    Call, Credential, Decoder, InjectPlan, Limits, Pipe, Redactor, Refusal, TaintFacts, flags,
    needles_for,
};
use bma_exec::call_build::{Assembled, Draft, assemble, refuse_token_set};
use bma_exec::gate_facts::GateInput;
use bma_exec::message::ExecRequest;
use bma_exec::result::{BodyResult, ExecResult, HttpResult};
use bma_exec::{capability, check, wire};
use bma_resolve::{
    Clock, HelperKeyring, ResolveInput, Resolved, Resolver, SecretControl, VaultKind,
};
use bma_types::Code;
use http::header::CONTENT_ENCODING;

use crate::Inner;
use crate::encoding::Encoding;
use crate::fetch_transport::{FetchTransport, read_body};
use crate::gate::check as gate_check;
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
    let (id, tainted_input) = (request.id.clone(), request.tainted_input);
    let mut result = match admitted(core, request).await {
        Ok(result) => result,
        Err((refusal, hash)) => {
            let mut result = ExecResult::refusal(&id, &refusal);
            result.request_hash = hash;
            result
        }
    };
    result.mark_tainted_input(tainted_input);
    result
}

type Refused = (Refusal, Option<String>);

fn bare(refusal: impl Into<Refusal>) -> Refused {
    (refusal.into(), None)
}

async fn admitted(core: &Inner, mut request: ExecRequest) -> Result<ExecResult, Refused> {
    let now_ms = core.host.unix_millis();
    let now = now_ms / 1000;
    if request.org != core.org {
        return Err(bare(
            Refusal::from(Code::BrokerRequestInvalid).with_cause("org"),
        ));
    }
    check::validate_shape(&request, now).map_err(bare)?;
    check::exp_within_ceiling(request.exp, now).map_err(bare)?;
    capability::admit(&EXTENSION, &request).map_err(bare)?;
    let keys = [format!("exec:{}", request.id)];
    if !core.claim(&keys, request.exp, now) || core.host.consumed(&keys).await {
        return Err(bare(Code::BrokerRequestReplayed));
    }
    core.host.consume(&keys, request.exp).await.map_err(bare)?;
    http(core, &mut request, now_ms).await
}

async fn http(core: &Inner, request: &mut ExecRequest, now_ms: u64) -> Result<ExecResult, Refused> {
    let now = now_ms / 1000;
    let limits = EXTENSION.clamp(Limits::from(request.limits));
    let parsed = wire::parse_owned(std::mem::take(&mut request.request)).map_err(bare)?;
    let draft = Draft::read(request, parsed, None, &limits).map_err(bare)?;
    let mut resolved = resolve(core, request, now).await.map_err(bare)?;
    if let Some(resolved) = &resolved {
        capability::admit_resolved(&EXTENSION, resolved).map_err(bare)?;
    }
    bma_exec::form::admit_row(resolved.as_mut(), &request.connection.fields).map_err(bare)?;
    refuse_token_set(resolved.as_ref()).map_err(bare)?;
    let Assembled {
        draft,
        binding,
        reserved,
        canonical,
        hash,
    } = assemble(request, draft, resolved.as_ref(), None, &limits, now).map_err(bare)?;
    let with_hash = |refusal: Refusal| (refusal, Some(hash.clone()));
    let list_hash = bma_exec::bulk::bind(request, &hash).map_err(with_hash)?;
    let header_names = draft.header_names(&reserved);
    let input = GateInput {
        request,
        canonical: &canonical,
        tags: resolved.as_ref().map_or(&[][..], |r| r.tags.as_slice()),
        consent: &request.consent,
        approval: request.approval.as_ref(),
        sql_class: None,
        list_hash: list_hash.as_deref(),
        body: Some(&draft.body),
        // The device's items are private: its gate reads the trust roots the host passed in.
        signed_gates: None,
        header_names: &header_names,
        encoding: draft.body_encoding(&reserved),
    };
    let matched = gate_check(core, &input, now).await.map_err(with_hash)?;
    let Draft {
        method,
        url,
        headers,
        body,
    } = draft;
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
    let mut transport = FetchTransport::new(deadline).map_err(with_hash)?;
    let landed = drive(&mut transport, &EXTENSION, &call, &mut warnings)
        .await
        .map_err(|refusal| with_hash(scrub_refusal(refusal, &needles)))?;
    let head = Head::of(&landed, &needles);
    // The browser decodes the body itself: the pipe's decoder is the identity. An encoding it
    // passed through is refused: what is not read is not scrubbed.
    let sent_as = landed.answer.headers.get(CONTENT_ENCODING);
    let sent_as = sent_as.map(|value| value.to_str().unwrap_or("unreadable"));
    let encoding = Encoding::of(sent_as).map_err(|code| with_hash(code.into()))?;
    let decoder = Decoder::for_encoding(None).map_err(|code| with_hash(code.into()))?;
    let mut pipe = Pipe::new(decoder, Redactor::new(needles), limits.max_response_bytes);
    let bytes = read_body(landed.answer.body, &mut pipe)
        .await
        .and_then(|bytes| encoding.check_decoded(&bytes).map(|()| bytes))
        .map_err(|code| with_hash(code.into()))?;
    let redactions = head.redactions + pipe.redactions();
    let facts = TaintFacts {
        session_tainted: call.session_tainted,
        credential: resolved.is_some(),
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
