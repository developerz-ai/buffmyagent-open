//! A sealed credential form at call time (plan 104 slice 27), shared by the native executor and
//! the WebAssembly core.
//!
//! The item holds several sealed fields and the rules that place them; the connection row holds
//! the form's plain values (`connection.fields`). In step order:
//!
//! 1. [`admit_plain`], right after the item is opened: a plain value is accepted only for a field
//!    the sealed form lists and does not force to be secret. So the app cannot hand in a value
//!    under a sealed field's name, nor keep a password on its row.
//! 2. [`fill`], after the sealed binding admitted the URL: a `{{name}}` of a sealed field (or of
//!    a one-time code) anywhere but the exact position a rule fills refuses the call
//!    (`X_SECRET_REFERENCE_INVALID`, with the allowed positions and never the agent's text), and
//!    a `{{name}}` of a plain field is replaced wherever it stands. The scope, the binding, the
//!    canonical request and the gate then judge the filled request.
//! 3. [`used_fields`]: every plain field a rule reads or a placeholder was filled with goes into
//!    the canonical request by name and value, so an approval covers what the rules will write.
//!    A sealed field is never among them.
//! 4. The rules themselves run in the broker, on every hop, after the binding admitted that hop
//!    (`bma_broker::InjectPlan`, `Call::plan`).

use std::collections::{BTreeMap, BTreeSet};

use bma_broker::inject_plan::{RequestBody, RequestParts};
use bma_broker::placeholder::{check_placeholders, fill_agent_placeholders};
use bma_broker::{BoundUrl, Refusal};
use bma_canon::{MAX_FIELD_VALUE, MAX_FIELDS};
use bma_resolve::{Resolved, ResolvedForm};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use zeroize::Zeroizing;

/// Judges the connection row's plain values against what was resolved: added to a sealed form
/// ([`admit_plain`]), and refused beside anything else, which has no field to hold them.
///
/// # Errors
///
/// [`admit_plain`]'s; `X_SECRET_BINDING_MISMATCH` for values beside a single sealed value;
/// `X_BROKER_REQUEST_INVALID` for values on a connection without a secret.
pub fn admit_row(
    resolved: Option<&mut Resolved>,
    plain: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    match resolved.map(|resolved| &mut resolved.form) {
        Some(Some(form)) => admit_plain(form, plain),
        _ if plain.is_empty() => Ok(()),
        Some(None) => Err(Code::SecretBindingMismatch.into()),
        None => Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("connection.fields")),
    }
}

/// Adds the connection row's plain values to the fields of `form`.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` for a value under a name the sealed form does not list as a plain
/// field (a sealed field, a field forced to be secret, an unknown name), with `meta.field` when
/// the name is one the form knows; `X_BROKER_REQUEST_INVALID` for too many values or one too
/// long.
pub fn admit_plain(
    form: &mut ResolvedForm,
    plain: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    if plain.len() > MAX_FIELDS || plain.values().any(|v| v.len() > MAX_FIELD_VALUE) {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("connection.fields"));
    }
    for (name, value) in plain {
        if !form.plain_names.iter().any(|listed| listed == name) {
            let refusal = Refusal::from(Code::SecretBindingMismatch);
            // Only a name the sealed form itself holds is echoed.
            return Err(match form.fields.sealed(name) {
                Some(_) => refusal.with_meta("field", name.as_str()),
                None => refusal,
            });
        }
        form.fields.insert_agent(name, value.clone())?;
    }
    Ok(())
}

/// A request after its plain placeholders were filled.
pub struct Filled {
    /// The URL: the same origin, the filled path and query.
    pub url: BoundUrl,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Bytes,
    /// The plain fields the call uses ([`used_fields`]), for its canonical request.
    pub fields: BTreeMap<String, String>,
}

/// The plain fields a call through `form` uses, by name: every one a rule reads and every one in
/// `filled` (the placeholders that were replaced). This is the canonical request's `fields`, for
/// every kind and every executor. A plain field that is not here reaches nothing: the rules read
/// no other, and a placeholder of it was not in the request.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a rule whose template does not parse.
pub fn used_fields(
    form: &ResolvedForm,
    filled: BTreeSet<String>,
) -> Result<BTreeMap<String, String>, Refusal> {
    let mut names = filled;
    for rule in &form.rules {
        names.extend(rule.reads()?);
    }
    // A sealed field and a one-time-code variable have no plain value: they drop out here.
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let value = form.fields.agent(&name)?.to_owned();
            Some((name, value))
        })
        .collect())
}

/// Checks the placeholders of a request to `url` and fills the plain ones. A request without a
/// plain placeholder comes back byte for byte.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID` for a sealed field's placeholder outside its rule's position
/// (`meta.field`, `meta.at`, `meta.allowed`); `X_HOST_URL_INVALID` when a filled value makes the
/// URL unreadable.
pub fn fill(
    form: &ResolvedForm,
    method: &Method,
    url: BoundUrl,
    headers: Vec<(String, String)>,
    body: Bytes,
) -> Result<Filled, Refusal> {
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let sent = (!body.is_empty()).then(|| RequestBody {
        content_type,
        bytes: Zeroizing::new(body.to_vec()),
    });
    let mut parts = RequestParts::new(method.clone(), &url, headers.clone(), sent);
    check_placeholders(&parts, &form.rules, &form.fields)?;
    let filled = fill_agent_placeholders(&mut parts, &form.fields);
    let untouched = filled.is_empty();
    let fields = used_fields(form, filled)?;
    if untouched {
        return Ok(Filled {
            url,
            headers,
            body,
            fields,
        });
    }
    let filled = format!("https://{}{}", url.authority(), parts.target().as_str());
    let url = BoundUrl::parse(&filled)?;
    let headers = parts
        .headers()
        .iter()
        .map(|(name, value)| (name.clone(), value.to_string()))
        .collect();
    let body = match parts.take_body() {
        Some(written) => Bytes::copy_from_slice(&written.bytes),
        None => body,
    };
    Ok(Filled {
        url,
        headers,
        body,
        fields,
    })
}

#[cfg(test)]
mod tests {
    use bma_broker::SecretBytes;
    use bma_broker::inject_plan::Fields;

    use super::*;

    /// A form with one sealed field and one listed plain field. The value is plain words.
    fn form() -> ResolvedForm {
        let mut fields = Fields::new();
        let value = ["plain", "words", "only"].join("-").into_bytes();
        fields
            .insert_sealed("api_key", SecretBytes::new(value))
            .unwrap();
        let rules = serde_json::from_str(
            r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"}]"#,
        )
        .unwrap();
        ResolvedForm {
            fields,
            rules,
            plain_names: vec!["account".to_owned()],
        }
    }

    fn row(name: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(name.to_owned(), "acme".to_owned())])
    }

    #[test]
    fn a_plain_value_is_taken_for_a_listed_field_only() {
        let mut taken = form();
        assert!(admit_plain(&mut taken, &row("account")).is_ok());
        assert_eq!(taken.fields.agent("account"), Some("acme"));
        for name in ["api_key", "password", "anything"] {
            let refused = admit_plain(&mut form(), &row(name)).unwrap_err();
            assert_eq!(refused.code, Code::SecretBindingMismatch, "{name}");
        }
        let long = BTreeMap::from([("account".to_owned(), "x".repeat(MAX_FIELD_VALUE + 1))]);
        let refused = admit_plain(&mut form(), &long).unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid);
    }

    #[test]
    fn a_request_without_a_plain_placeholder_comes_back_byte_for_byte() {
        let mut taken = form();
        admit_plain(&mut taken, &row("account")).unwrap();
        let url = BoundUrl::parse("https://api.example.com/v1/items?").unwrap();
        let headers = vec![("X-Note".to_owned(), "as sent".to_owned())];
        let body = Bytes::from_static(b"{\"a\": 1}");
        let same = fill(
            &taken,
            &Method::POST,
            url.clone(),
            headers.clone(),
            body.clone(),
        )
        .unwrap();
        assert_eq!(
            (same.url.as_str(), &same.headers, &same.body),
            (url.as_str(), &headers, &body)
        );
    }

    #[test]
    fn a_plain_placeholder_is_filled_and_a_sealed_one_refuses() {
        let mut taken = form();
        admit_plain(&mut taken, &row("account")).unwrap();
        let url = BoundUrl::parse("https://api.example.com:8443/orgs/{{account}}?q={{account}}");
        let filled = fill(&taken, &Method::GET, url.unwrap(), Vec::new(), Bytes::new()).unwrap();
        assert_eq!(
            filled.url.as_str(),
            "https://api.example.com:8443/orgs/acme?q=acme"
        );
        let leak = BoundUrl::parse("https://api.example.com/orgs/{{api_key}}").unwrap();
        let refused = fill(&taken, &Method::GET, leak, Vec::new(), Bytes::new())
            .err()
            .unwrap();
        assert_eq!(refused.code, Code::SecretReferenceInvalid);
        assert!(
            refused
                .meta
                .iter()
                .any(|(name, value)| *name == "allowed" && value == "header:x-api-key")
        );
    }
}
