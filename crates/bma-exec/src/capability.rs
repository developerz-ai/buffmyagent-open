//! The request-level capability check (104/23): what one [`ExecRequest`] needs from the
//! [`CapabilitySet`] of the place it runs, refused before anything is resolved or sent. The
//! native executor runs it in step 1 for its profile's set; the WebAssembly core runs it for
//! the extension's. The decision itself is `bma_broker`'s [`CapabilitySet::check`].
//!
//! Where the set pins addresses, the dial's screen judges the target, with its own codes. Where
//! it cannot (the extension), an IP literal or an internal name is refused here.

use bma_broker::{BoundUrl, CapabilitySet, Injection, Limits, Need, Refusal, target_needs};

use crate::egress::EgressMode;
use crate::message::{ExecRequest, Kind};

/// The connection kind's name, as the capability table lists it.
#[must_use]
pub const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Http => "http",
        Kind::Sql => "sql",
        Kind::McpHttp => "mcp_http",
        Kind::S3Presign => "s3_presign",
        Kind::CfPublish => "cf_publish",
        Kind::Imap => "imap",
    }
}

/// Refuses `request` when it needs a capability outside `set`: its kind, a proxy hop, a vendor
/// adapter, a way out it does not take, an event stream past the set's limit, a header the set refuses, or (where `set`
/// cannot pin) an IP literal or an internal name.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED` with `meta.capability`.
pub fn admit(set: &CapabilitySet, request: &ExecRequest) -> Result<(), Refusal> {
    let kind = request.connection.kind;
    let names = header_names(request);
    let mut needs = vec![Need::Kind(kind_name(kind))];
    let proxied = request.proxy.is_some()
        || request
            .egress
            .is_some_and(|egress| egress.mode == EgressMode::Proxy);
    if proxied {
        needs.push(Need::ProxyHop);
    }
    set.check(&needs)?;
    // The way out before the request: a call for another place is not judged further.
    if let Some(egress) = request.egress {
        egress.mode.admit(set)?;
    }
    for scheme in references(request).filter_map(vendor_scheme) {
        needs.push(Need::VendorAdapter(scheme));
    }
    if kind == Kind::McpHttp {
        // An event stream is read until the call's deadline: that is how long it may stream.
        needs.push(Need::EventStream(Limits::from(request.limits).deadline));
    }
    needs.extend(names.iter().map(|name| Need::Header(name)));
    let target = (!set.address_pinning)
        .then(|| {
            request
                .request
                .get("url")
                .and_then(serde_json::Value::as_str)
        })
        .flatten()
        .and_then(|url| BoundUrl::parse(url).ok());
    if let Some(url) = &target {
        needs.extend(target_needs(url));
    }
    set.check(&needs)
}

/// Refuses a sealed injection `set` cannot write, once the secret is resolved.
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED`, `meta.capability` `injection_kinds`.
pub fn admit_injection(set: &CapabilitySet, injection: &Injection) -> Result<(), Refusal> {
    set.check(&[Need::Injection(injection.kind())])
}

/// Refuses what a resolved secret needs written that `set` cannot write: its one injection, or
/// each rule of its sealed form, by the injection kind that writes the same place
/// (`InjectRule::capability`).
///
/// # Errors
///
/// `X_HELPER_UNSUPPORTED`, `meta.capability` `injection_kinds`.
pub fn admit_resolved(
    set: &CapabilitySet,
    resolved: &bma_resolve::Resolved,
) -> Result<(), Refusal> {
    match &resolved.form {
        None => admit_injection(set, &resolved.inject),
        Some(form) => {
            let needs: Vec<Need<'_>> = form
                .rules
                .iter()
                .map(|rule| Need::Injection(rule.capability()))
                .collect();
            set.check(&needs)
        }
    }
}

/// Every reference text the request names: the connection's, its fallbacks', the proxy login's.
fn references(request: &ExecRequest) -> impl Iterator<Item = &str> {
    let secret = request.connection.secret.as_ref();
    let own = secret.map(|s| s.reference.as_str());
    let fallback = secret
        .into_iter()
        .flat_map(|s| s.fallback.iter().map(|f| f.reference.as_str()));
    let proxy = request
        .proxy
        .as_ref()
        .and_then(|p| p.secret.as_ref())
        .map(|s| s.reference.as_str());
    own.into_iter().chain(fallback).chain(proxy)
}

/// `op` or `bw` for a vendor reference, else `None`.
fn vendor_scheme(reference: &str) -> Option<&'static str> {
    ["op", "bw"].into_iter().find(|scheme| {
        reference
            .strip_prefix(scheme)
            .is_some_and(|rest| rest.starts_with("://"))
    })
}

/// The caller's header names, lowercase, from the kind request as sent (`[[name, value]]`).
fn header_names(request: &ExecRequest) -> Vec<String> {
    request
        .request
        .get("headers")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|pair| pair.get(0).and_then(serde_json::Value::as_str))
        .map(str::to_ascii_lowercase)
        .collect()
}
