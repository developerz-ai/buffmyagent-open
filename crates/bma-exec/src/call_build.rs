//! Steps 2 to 6 of an `http` call that need no executor, shared by the native executor and the
//! WebAssembly core, so no check runs in one place only: [`Draft::read`] before the secret is
//! resolved, [`assemble`] after it.

use std::collections::BTreeSet;
use std::time::{Duration, UNIX_EPOCH};

use bma_broker::inject_plan::InjectPlan;
use bma_broker::{Binding, BoundUrl, Injection, Limits, Refusal};
use bma_canon::{CanonicalRequest, SecretRole};
use bma_resolve::Resolved;
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::body_encoding::BodyEncoding;
use crate::message::{ExecRequest, HttpRequest, Kind};
use crate::{form, mcp_body, secret_use, wire};

/// The caller's request, read and admitted by the connection's scope and limits, before any
/// secret is read.
pub struct Draft {
    /// The method.
    pub method: Method,
    /// The URL, parsed once and used from here on.
    pub url: BoundUrl,
    /// The caller's headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Bytes,
}

/// A call built up to its request hash: what the gate judges and what is sent.
pub struct Assembled {
    /// The request, its plain placeholders filled.
    pub draft: Draft,
    /// The binding enforced: the sealed one, or the row's for a connection without a secret.
    pub binding: Binding,
    /// The headers the secret will write, lowercase ([`wire::reserved_headers`]).
    pub reserved: Vec<String>,
    /// The canonical request.
    pub canonical: CanonicalRequest,
    /// Its hash, lowercase hex.
    pub hash: String,
}

impl Draft {
    /// Steps 2 and 3: the URL, the method, the connection's scope and the request body cap.
    /// `body` is the body when the caller decoded it already; `None` decodes `body_b64`.
    ///
    /// # Errors
    ///
    /// `X_HOST_URL_INVALID`, `X_HOST_METHOD_NOT_ALLOWED`, the scope's refusal,
    /// `X_BROKER_REQUEST_INVALID` for a body that is not base64url or on a safe method,
    /// `X_HOST_RESPONSE_TOO_LARGE` with `meta.side` `request` for one over the cap.
    pub fn read(
        request: &ExecRequest,
        mut http: HttpRequest,
        body: Option<Bytes>,
        limits: &Limits,
    ) -> Result<Self, Refusal> {
        let url = BoundUrl::parse(&http.url)?;
        let method = bma_broker::method::parse(&http.method)?;
        request.connection.scope.check(&method, &url)?;
        let body = match body {
            Some(body) => body,
            None => wire::take_body(&mut http)?,
        };
        let draft = Self {
            method,
            url,
            headers: http.headers,
            body,
        };
        // Both before the secret (review round 4, 2), and the cap before anything reads the
        // body: every later pass over it costs in proportion to its size.
        draft.check_body(limits)?;
        Ok(draft)
    }

    /// The names of the headers about to be sent, for the gate: the caller's and those the
    /// secret's injection or a form's rules write (`reserved`), so a rule that writes a method
    /// override header is seen before it is applied. Lower case, sorted, without repeats.
    #[must_use]
    pub fn header_names(&self, reserved: &[String]) -> Vec<String> {
        let own = self
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase());
        let mut names: Vec<String> = own.chain(reserved.iter().cloned()).collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// How the headers about to be sent say the body is written, for the gate.
    #[must_use]
    pub fn body_encoding(&self, reserved: &[String]) -> BodyEncoding {
        BodyEncoding::of(&self.headers, reserved)
    }

    fn check_body(&self, limits: &Limits) -> Result<(), Refusal> {
        limits.check_request_body(self.body.len())?;
        wire::no_body_on_safe(&self.method, &self.body)
    }
}

/// Refuses an OAuth token set sealed in the request: it comes only from custody (`mcp_http`).
/// Its whole value, the refresh token included, would be sent as the bearer.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED`.
pub fn refuse_token_set(resolved: Option<&Resolved>) -> Result<(), Refusal> {
    match resolved {
        Some(resolved) if resolved.inject == Injection::OauthAccessToken => {
            Err(Code::SecretFormatUnsupported.into())
        }
        _ => Ok(()),
    }
}

/// Step 5: the binding the call is held to, the sealed one or the row's for a connection without
/// a secret, once it admitted the URL.
///
/// # Errors
///
/// The binding's refusal, or the row's when it has none that parses.
pub fn admitted(
    request: &ExecRequest,
    draft: &Draft,
    resolved: Option<&Resolved>,
) -> Result<Binding, Refusal> {
    let binding = match resolved {
        Some(resolved) => resolved.binding.clone(),
        None => wire::row_binding(request)?,
    };
    binding.check(&draft.url)?;
    Ok(binding)
}

/// Refuses a sealed rule that writes which tool a call runs, or makes a tool call of a body that
/// was none: the gate reads the caller's body, so it would judge another call than the one sent.
/// Refused also when the rule writes what the caller wrote already, or the answer would tell a
/// guess at the sealed value from a hit.
fn same_tool(plan: &InjectPlan<'_>, draft: &Draft, written: &[u8]) -> Result<(), Refusal> {
    let read = |body| mcp_body::tool_if_any(draft.method.as_str(), body);
    let writes_tool = || {
        ["/method", "/params/name"]
            .iter()
            .any(|at| plan.writes_json(at))
    };
    match (read(&draft.body), read(written)) {
        // The caller's own body cannot be read: a gate that asks for the tool refuses it.
        (Err(_), _) | (Ok(None), Ok(None)) => Ok(()),
        (Ok(asked), Ok(sent)) if asked == sent && !writes_tool() => Ok(()),
        _ => Err(Refusal::from(Code::SecretFormatUnsupported)
            .with_cause("a sealed rule may not write which tool a call runs")),
    }
}

/// Steps 5 and 6, for a call at `now` (Unix seconds): the sealed binding admits the URL before
/// anything is built with the secret; a sealed form's placeholders are judged and filled, and
/// the scope, the binding and the cap judge the filled request; its rules are tried on it, so a
/// request they cannot be written into is refused while its approval is still unspent; and the
/// canonical request is built from what will be sent, with every secret the call uses: the
/// connection's and the `login` of its proxy.
///
/// # Errors
///
/// The binding's, the scope's, the form's or the canonical request's refusal.
pub fn assemble(
    request: &ExecRequest,
    draft: Draft,
    resolved: Option<&Resolved>,
    login: Option<&Resolved>,
    limits: &Limits,
    now: u64,
) -> Result<Assembled, Refusal> {
    let binding = admitted(request, &draft, resolved)?;
    let reserved = wire::reserved_headers(resolved);
    let (draft, filled) = match resolved.and_then(|r| r.form.as_ref()) {
        None => (draft, BTreeSet::new()),
        Some(form) => {
            let (draft, filled) = form::fill(form, draft, limits)?;
            request.connection.scope.check(&draft.method, &draft.url)?;
            binding.check(&draft.url)?;
            draft.check_body(limits)?;
            let plan = InjectPlan::build(&form.rules, &form.fields, now)?;
            if request.connection.kind == Kind::McpHttp && plan.writes_body() {
                // The executor writes messages of its own to an MCP server (the session's
                // handshake), and no rule of a call's body fits those.
                return Err(Refusal::from(Code::SecretFormatUnsupported)
                    .with_cause("an MCP connection takes no rule that writes into the body"));
            }
            let written = plan.rehearse(
                &draft.method,
                &draft.url,
                &draft.headers,
                &draft.body,
                UNIX_EPOCH + Duration::from_secs(now),
            )?;
            if plan.writes_body() {
                same_tool(&plan, &draft, &written)?;
            }
            (draft, filled)
        }
    };
    let own = resolved.map(|resolved| secret_use::connection(resolved, filled));
    let mut secrets: Vec<_> = own.transpose()?.into_iter().collect();
    secrets.extend(login.map(|login| secret_use::named(SecretRole::Proxy, login)));
    let (canonical, hash) = wire::canonical_http(request, &draft, &reserved, secrets)?;
    Ok(Assembled {
        draft,
        binding,
        reserved,
        canonical,
        hash,
    })
}
